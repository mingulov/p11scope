#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Upgrade cells: package upgrade (gate 5) and report compat (gate 6).

Gate 5 is a root-only cell (installs DEB/RPM); this suite pins its script
contract without installing: argument parsing, the non-root refusal, typed
emitter behaviour through the script's self-test mode, and the full gate
body through a typed fake package root. The live upgrade runs in the
upgrade-cells workflow and on the fedora host via scripts/upgrade-gate5.sh.

Gate 6's end-to-end leg lives in .github/workflows/upgrade-cells.yml and in
the release-candidate host runs. This suite pins its pure typed checks, its
run_gate activation wiring through typed doubles, sparse-artifact refusals,
and the exact B1/B2/B3 schema deltas from the tree alone.
"""

import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
GATE5 = ROOT / "scripts/upgrade-gate5.sh"
GATE6_PATH = ROOT / "scripts/upgrade-gate6.py"


def load_gate6():
    spec = importlib.util.spec_from_file_location("upgrade_gate6_under_test", GATE6_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_vocab_generator():
    spec = importlib.util.spec_from_file_location(
        "generate_reason_vocabularies_under_test",
        ROOT / "scripts/generate-reason-vocabularies.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_workload():
    spec = importlib.util.spec_from_file_location(
        "upgrade_softhsm_workload_under_test",
        ROOT / "scripts/upgrade-softhsm-workload.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_sweep():
    spec = importlib.util.spec_from_file_location(
        "upgrade_mutation_sweep_under_test",
        ROOT / "scripts/upgrade-mutation-sweep.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def artifact_pin(name):
    """Read one committed sha256 pin (single source: the manifest file)."""
    manifest = json.loads((ROOT / "scripts/upgrade-artifact-pins.json").read_text())
    return manifest["artifacts"][name]["sha256"]


def load_artifact_validation():
    spec = importlib.util.spec_from_file_location(
        "upgrade_artifact_validation_under_test",
        ROOT / "scripts/upgrade_artifact_validation.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_package_release():
    spec = importlib.util.spec_from_file_location(
        "package_release_under_test", ROOT / "scripts/package-release.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_executable(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(0o755)


LEDGER_CALLS_PER_DIGEST = [
    "C_GetSlotList",
    "C_GetSlotList",
    "C_OpenSession",
    "C_DigestInit",
    "C_Digest",
    "C_CloseSession",
]
LEDGER_CHILD_COUNT = 10

LIVE_EXACT_PID = 4242
LIVE_EXACT_COUNT = 504
LIVE_EXACT_FIXTURE_SHA256 = (
    "ad0b6e338a48b67f90eac7e194a6ad136a6b5c8eb235e6c5155ac2a4882b90b2"
)


def live_exact_entries():
    """The real live v0.7.2 exact counted edge entries object.

    Extracted verbatim from the fix14 sm1 capture's new-build report
    (v072-inventory.json edge c0/m0; sha256
    bb9e1b2e669556c6de530182db5e2994951cc8c98304305370c03a4add2c17fd);
    the committed copy is tests/fixtures/upgrade/live-exact-entries.json.
    Every exact-shape test mutates a copy of this object, never a
    hand-shaped double.
    """
    payload = json.loads(
        (ROOT / "tests/fixtures/upgrade/live-exact-entries.json").read_text()
    )
    return copy.deepcopy(payload["entries"])


def exact_shape_doc(entries):
    """One-row inventory doc carrying one edge entries object."""
    return {
        "callers": [{"id": "c0", "pid": LIVE_EXACT_PID}],
        "edges": [{"caller": "c0", "entries": entries}],
    }


def ledger_child_record(index, pid, start_mono, start_wall=1700000000.0,
                        digests=8, exit_code=0):
    """One typed workload ledger child record (mirrors the producer)."""
    return {
        "ledger_version": 1,
        "index": index,
        "pid": pid,
        "start_mono": start_mono,
        "start_wall": start_wall,
        "digests_completed": digests,
        "calls_per_digest": list(LEDGER_CALLS_PER_DIGEST),
        "exit_code": exit_code,
    }


def write_ledger_dir(base, *, n=LEDGER_CHILD_COUNT, first_pid=4242,
                     attach_mono=1000.0, birth_offset=10.0, spacing=1.2,
                     crashed=(), missing=(), no_final=False, no_attach=False,
                     final_overrides=None, pids=None):
    """Write a workload ledger dir: child-NN.json records + final + attach.

    crashed indexes land in final.crashed (exit 1, completed excludes
    them); missing indexes are claimed by final but have no record file.
    """
    base.mkdir(parents=True, exist_ok=True)
    pids = list(pids) if pids is not None else [first_pid + i for i in range(n)]
    children = [i for i in range(n) if i not in crashed]
    for i in children:
        if i in missing:
            continue
        record = ledger_child_record(
            i, pids[i], attach_mono + birth_offset + i * spacing)
        (base / f"child-{i:02d}.json").write_text(json.dumps(record))
    for i in crashed:
        record = ledger_child_record(
            i, pids[i], attach_mono + birth_offset + i * spacing,
            digests=None, exit_code=1)
        (base / f"child-{i:02d}.json").write_text(json.dumps(record))
    if not no_final:
        final = {
            "ledger_version": 1,
            "child_count": n,
            "spawned": n,
            "completed": len(children),
            "children": children,
            "crashed": [
                {"index": i, "pid": pids[i], "exit_code": 1}
                for i in crashed
            ],
            "workload_pid": 4241,
        }
        if final_overrides:
            final.update(final_overrides)
        (base / "final.json").write_text(json.dumps(final))
    if not no_attach:
        (base / "attach.json").write_text(json.dumps({
            "attach_mono": attach_mono,
            "capture_started_wall": 1700000000.0,
        }))
    return base


def ledgered_doc(*, n_rows=LEDGER_CHILD_COUNT, first_pid=4242, measured=True,
                 edge_count=48, folded_pids=(), departed_measured=True,
                 departed_count=0, gap_pids=(),
                 gap_reason="use_before_admission", coverage_state="counted",
                 lossy=False, saturated=False):
    """Minimal inventory doc whose caller/edge/folded/gap pids are known.

    Row edges carry the full canonical exact shape (the live v0.7.2
    c0/m0 edge keys with fixture clocks); measured=True is fully
    exact; each axis mutates independently per test.
    """
    callers = []
    edges = []
    for i in range(n_rows):
        callers.append({
            "id": f"c{i}", "pid": first_pid + i,
            "first_seen_ns": 0, "last_seen_ns": 100 if i == 0 else 10,
        })
        edges.append({
            "caller": f"c{i}",
            "entries": {
                "cap": 18446744073709551615,
                "count": edge_count,
                "coverage": {
                    "detail": None,
                    "first_ns": None,
                    "lossy": lossy,
                    "reason": None,
                    "since_ns": 0,
                    "state": coverage_state,
                    "until_ns": None,
                },
                "first_seen_ns": 110,
                "in_flight": False,
                "last_seen_ns": 190,
                "observation": (
                    "observed" if measured
                    else "unknown (usage observation unavailable)"
                ),
                "saturated": saturated,
            },
        })
    departed = None
    if folded_pids:
        departed = {
            "callers": len(folded_pids),
            "edges": len(folded_pids),
            "entries": {
                "count": departed_count,
                "coverage": {
                    "counted": 1 if departed_measured else 0,
                    "witnessed": 0,
                    "watched_no_use": 0,
                },
            },
            "identities": [
                {"caller": f"fold{pos}", "pid": pid}
                for pos, pid in enumerate(folded_pids)
            ],
        }
    gaps = [
        {
            "budget": None, "caller": None, "module": None, "pid": pid,
            "reason": gap_reason, "repeats": 1,
            "subject": "short-lived caller shed before admission",
        }
        for pid in gap_pids
    ]
    return {
        "callers": callers, "edges": edges,
        "modules": [{"departed_use": departed}], "gaps": gaps,
    }


def substantive_inventory(schema="p11scope/inventory/v1"):
    """One small but fully typed inventory document used by typed doubles.

    The body lives in tests/fixtures/upgrade/valid-inventory.json so the
    gate5 simulation mock (a separate script) consumes the identical bytes.
    """
    document = json.loads(
        (ROOT / "tests/fixtures/upgrade/valid-inventory.json").read_text()
    )
    document["schema"] = schema
    return document


def inventory_cbom_properties(document):
    """The inventory flow-through properties a non-vacuous cbom must carry."""
    observation = document["observation"]
    object_observations = document.get("object_observations")
    if object_observations is None:
        object_render = "absent"
    elif object_observations.get("status") == "populated":
        object_render = "populated"
    else:
        object_render = f"{object_observations.get('status')} ({object_observations.get('reason')})"
    properties = {
        "p11scope:source_schema": "p11scope/inventory/v1",
        "p11scope:scope": document["scope"],
        "p11scope:window": (
            f"{observation['started_ns']}..{observation['ended_ns']} (CLOCK_MONOTONIC ns)"
        ),
        "p11scope:passes": str(observation["passes"]),
        "p11scope:source_gaps": str(len(document["gaps"])),
        "p11scope:established_source_query": "0",
        "p11scope:established_source_creation_success": "0",
        "p11scope:established_source_unrecorded": "0",
        "p11scope:object_observations": object_render,
        "p11scope:applications": "1",
        "p11scope:providers": str(len(document["modules"])),
        "p11scope:algorithms": "1",
        "p11scope:keys": "0",
        "p11scope:callers_unknown_exe": "0",
        "p11scope:mechanisms_unnamed": "0",
        "p11scope:mechanisms_unknown_primitive": "0",
        "p11scope:keys_unknown_size": "0",
        "p11scope:keys_unknown_type": "0",
    }
    subjects = sorted({row["subject"] for row in document["gaps"]})
    if subjects:
        properties["p11scope:gap_subjects"] = ",".join(subjects)
    return properties


def diff_snapshot(source):
    """One substantive typed diff snapshot projection for harness documents.

    Snapshots and evidence pools are projections, not copies: label
    references become pool indices, coverage moves out of entries, and
    report-only rows (ids, incarnations, launched_by, initialize,
    mechanisms/operations details) are dropped, mirroring the producer.
    """
    caller_index = {row["id"]: pos for pos, row in enumerate(source["callers"])}
    module_index = {row["id"]: pos for pos, row in enumerate(source["modules"])}
    callers = []
    for row in source["callers"]:
        callers.append({
            "pid": row["pid"],
            "start_time": row["start_time"],
            "start_time_unit": row["start_time_unit"],
            "image": {
                "authority": row["image"]["authority"],
                "exe": copy.deepcopy(row["image"]["exe"]),
                "exec_observed": row["image"]["exec_observed"],
            },
            "lifecycle": row["lifecycle"],
            "lifecycle_reason": row.get("lifecycle_reason"),
            "first_seen_ns": row["first_seen_ns"],
            "last_seen_ns": row["last_seen_ns"],
            "retired": row["retired"],
        })
    modules = []
    for row in source["modules"]:
        # Pool departed rows are flattened aggregates, not copies: counts and
        # reason maps only. The gate never relates pool aggregates back to
        # the report fold, so the double carries minimal valid content.
        departed = row.get("departed_use")
        pool_departed = None
        if departed is not None:
            pool_departed = {
                "callers": 1,
                "edges": 1,
                "entries": {
                    "count": 0, "counted": 0, "forwarding": 0, "in_flight": 0,
                    "logical": 0, "lossy": 0, "observation": {},
                    "pid_exit": 0, "saturated": 0, "unknown": {},
                    "watched_no_use": 0, "witnessed": 0,
                },
                "identities": [],
                "identities_dropped": 0,
                "identities_saturated": False,
                "instances": {
                    "api_returns": 0, "api_returns_saturated_rows": 0,
                    "folded": 0, "historical_only_returns": 0,
                    "loss_reasons": {}, "lossy_rows": 0, "null_reasons": 0,
                    "observed": 0, "reasons": {}, "retired": 0,
                    "settled_live": 0, "uncertain": 0,
                },
                "mapping": {
                    "deep_scan": 0, "ended": 0, "interruptions": 0,
                    "mapped": 0, "maps_match": 0, "reasons": {},
                    "reasons_overflow": 0, "uncertain": 0,
                },
                "mechanisms": [],
                "mechs_overflow": 0,
                "mechs_overflow_calls": 0,
                "mechs_overflow_errors": 0,
                "operations": None,
                "semantic_labels": {},
            }
        unbound = copy.deepcopy(row["unbound_use"])
        if isinstance(unbound, dict):
            # Snapshot projection, mirroring the producer (verified
            # against live diff bytes and input.rs): the device pair
            # re-encodes to one integer and identity arbitration rows
            # are dropped. The exact kdev encoding is irrelevant here;
            # the double keeps shape validity with the minor number.
            for executable in unbound.get("executables", []):
                dev = executable.get("dev", {})
                executable["dev"] = (
                    dev.get("minor") if isinstance(dev, dict) else dev
                )
                executable.pop("identity_ambiguous", None)
                executable.pop("identity_candidates", None)
        modules.append({
            "paths": list(row["paths"]),
            "identity": copy.deepcopy(row["identity"]),
            "admission": copy.deepcopy(row["admission"]),
            "lifecycle": row["lifecycle"],
            "unloaded_observed": row["unloaded_observed"],
            "unbound_use": unbound,
            "departed_use": pool_departed,
        })
    edges = []
    for row in source["edges"]:
        entries = copy.deepcopy(row["entries"])
        coverage = entries.pop("coverage")
        edges.append({
            "caller": caller_index[row["caller"]],
            "module": module_index[row["module"]],
            "mapping": copy.deepcopy(row["mapping"]),
            "entries": entries,
            "coverage": coverage,
            "semantics": row["semantics"],
        })
    gaps = []
    for row in source["gaps"]:
        gaps.append({
            "caller": None if row["caller"] is None else caller_index[row["caller"]],
            "module": None if row["module"] is None else module_index[row["module"]],
            "pid": row["pid"],
            "subject": row["subject"],
            "reason": row["reason"],
            "budget": copy.deepcopy(row["budget"]),
            "repeats": row["repeats"],
        })
    budgets = {
        key: {
            subkey: source["budgets"][key][subkey]
            for subkey in ("limit", "occupied", "refused")
        }
        for key in (
            "callers", "modules", "edges", "endpoints", "inventory_endpoints",
            "inventory_attach_modules",
        )
    }
    budgets.update({
        key: copy.deepcopy(source["budgets"][key])
        for key in ("counters", "semantic_state", "retained_history", "native_preadmission")
    })
    return {
        "scope": source["scope"],
        "clock": dict(source["clock"]),
        "observation": {
            "started_ns": source["observation"]["started_ns"],
            "ended_ns": source["observation"]["ended_ns"],
            "passes": source["observation"]["passes"],
            "usage_feed": source["observation"]["usage_feed"],
            "lane": "native",
            "settlement": "unsettled",
            "retirement": "closed",
            "attach": {
                "selection": "auto",
                "mechanism": "uprobe-multi",
                "fallback": None,
                "scope_filter": "bpf-cgroup",
            },
            "lifecycle": {
                "records": 0,
                "ring_loss": 0,
                "malformed": 0,
                "failed_quanta": 0,
                "recovery_rescans": 0,
            },
            "native_witnesses": dict(source["observation"]["native_witnesses"]),
        },
        "pid_namespace": dict(source["pid_namespace"]),
        "scope_completeness": "unknown",
        "reported_gaps": len(source["gaps"]),
        "suppressed_gaps": source["gaps_suppressed"],
        "refusals": {
            "reported_budget_gaps": 0,
            "budget_counters": {
                "callers": 0,
                "edges": 0,
                "endpoints": 0,
                "inventory_attach_modules": 0,
                "inventory_endpoints": 0,
                "modules": 0,
                "native_preadmission": 0,
                "semantic_state": 0,
            },
        },
        "budgets": budgets,
        "loss_evidence": {
            "lifecycle": {
                "records": 0,
                "ring_loss": 0,
                "malformed": 0,
                "failed_quanta": 0,
                "recovery_rescans": 0,
            },
            "native_witnesses": dict(source["observation"]["native_witnesses"]),
        },
        "gaps": gaps,
        "evidence": {
            "callers": callers,
            "modules": modules,
            "edges": edges,
            "caller_occurrences": list(range(len(source["callers"]))),
            "module_occurrences": list(range(len(source["modules"]))),
            "edge_occurrences": list(range(len(source["edges"]))),
        },
    }


def valid_diff_document(before_source, after_source):
    """One typed nonzero-projection diff consistent with the two inputs."""
    same = before_source == after_source
    application_path = before_source["callers"][0]["image"]["exe"]["path"]
    digest = before_source["modules"][0]["identity"]["sha256"]
    changes = [] if same else ["caller_population"]
    application_changes = [] if same else [
        {
            "key": {"exe_path_ref": 0, "sha256": digest},
            "presence": "both",
            "changes": changes,
            "before": [0],
            "after": [0],
            "before_population": {"callers": [0], "modules": [0]},
            "after_population": {"callers": [0], "modules": [0]},
        }
    ]
    return {
        "schema": "p11scope/inventory-diff/v1",
        "before": diff_snapshot(before_source),
        "after": diff_snapshot(after_source),
        "comparison": {
            "host_relation": "unknown",
            "boot_relation": "unknown",
            "process_continuity": "unknown",
            "physical_continuity": "unknown",
            "counter_relation": "independent_windows",
            "scope_relation": (
                "same_recorded_label"
                if before_source["scope"] == after_source["scope"]
                else "different_recorded_labels"
            ),
            "application_paths": [application_path],
        },
        "summary": {
            "application_groups_compared": 1,
            "application_groups_changed": 0 if same else 1,
            "content_both": 1,
            "content_before_only": 0,
            "content_after_only": 0,
            "module_paths_changed": 0,
            "unresolved_observations": 0,
        },
        "module_contents": [
            {"key": {"sha256": digest}, "presence": "both", "changes": [], "before": [0], "after": [0]}
        ],
        "application_changes": application_changes,
        "module_path_changes": [],
        "unresolved": [],
        "limitations": [
            "absence_is_not_removal",
            "application_groups_use_recorded_paths",
            "counts_are_independent_windows",
            "host_boot_continuity_unknown",
            "physical_continuity_unknown",
            "process_continuity_unknown",
            "scope_completeness_unknown",
            "semantic_details_not_compared",
        ],
    }


MOCK_PACKAGE_TOOL = r'''#!/usr/bin/env python3
import json
import os
import shutil
import sys
from pathlib import Path


def package_version(path):
    version = ""
    for line in Path(path).read_text().splitlines():
        if line.startswith("version="):
            version = line.split("=", 1)[1]
            break
    side = "old" if version == "0.7.1" else "new"
    if control(f"metadata-{side}-empty"):
        return ""
    return version


def state_dir():
    return Path(os.environ["SIM_STATE_DIR"])


def control(name):
    path = state_dir() / name
    return path if path.exists() else None


def control_text(name):
    path = control(name)
    return path.read_text().strip() if path else None


def install_package(package):
    state = state_dir()
    version = package_version(package)
    side = "old" if version == "0.7.1" else "new"
    if control(f"fail-{side}-install"):
        return 1
    (state / "installed-version").write_text(version)
    binary = Path(os.environ["SIM_P11SCOPE_BIN"])
    if control(f"skip-binary-{side}"):
        binary.unlink(missing_ok=True)
    else:
        binary.parent.mkdir(parents=True, exist_ok=True)
        fixture = Path(os.environ["SIM_FIXTURE_DIR"]) / "valid-inventory.json"
        inventory = json.loads(fixture.read_text())
        correct_inventory = json.dumps(inventory, separators=(",", ":"))
        wrong_inventory = json.dumps({**inventory, "schema": "wrong/schema"}, separators=(",", ":"))
        script = """#!/bin/sh
state=${SIM_STATE_DIR:?}
version="$(cat "$state/installed-version" 2>/dev/null || printf unknown)"
case "$version" in
  0.7.1) side=old ;;
  *) side=new ;;
esac
if [ -f "$state/binary-$side-version" ]; then
  version="$(cat "$state/binary-$side-version")"
fi
if [ "${1:-}" = "--version" ]; then
  printf 'p11scope %s\n' "$version"
  exit 0
fi
if [ "${1:-}" = "doctor" ]; then
  rc=0
  [ -f "$state/doctor-$side-rc" ] && rc="$(cat "$state/doctor-$side-rc")"
  if [ ! -f "$state/doctor-$side-no-line" ]; then
    printf 'Doctor: fake\n'
  fi
  exit "$rc"
fi
if [ "${1:-}" = "inventory" ]; then
  out=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -o) out="$2"; shift 2 ;;
      --output-owner) shift 2 ;;
      *) shift ;;
    esac
  done
  [ -n "$out" ] || exit 2
  if [ -f "$state/capture-$side-sparse" ]; then
    printf '{"schema":"p11scope/inventory/v1"}\n' >"$out"
  elif [ -f "$state/capture-$side-wrong-schema" ]; then
    printf '%s\n' '__WRONG_INVENTORY__' >"$out"
  else
    printf '%s\n' '__CORRECT_INVENTORY__' >"$out"
  fi
  rc=0
  [ -f "$state/capture-$side-rc" ] && rc="$(cat "$state/capture-$side-rc")"
  exit "$rc"
fi
exit 2
""".replace("__CORRECT_INVENTORY__", correct_inventory).replace("__WRONG_INVENTORY__", wrong_inventory)
        binary.write_text(script)
        binary.chmod(0o755)
    if version != "0.7.1":
        fmt = os.environ["SIM_FORMAT"]
        if control("corrupt-recovery-on-new"):
            recovery = Path(os.environ["SIM_RECOVERY_DIR"]) / f"gate5-canary-{fmt}"
            with recovery.open("a") as handle:
                handle.write("corrupted\n")
        if control("corrupt-report-on-new"):
            report = Path(os.environ["SIM_WORKDIR"]) / f"operator-report-{fmt}.json"
            with report.open("a") as handle:
                handle.write("corrupted\n")
    return 0


WART_11_RPM = [
    "/usr/share/doc/p11scope",
    "/usr/share/doc/p11scope/LICENSES",
    "/usr/share/doc/p11scope/notices",
    "/usr/share/doc/p11scope/notices/licenses",
    "/usr/share/doc/p11scope/notices/licenses/cargo",
    "/usr/share/doc/p11scope/notices/licenses/package-files",
    "/usr/share/doc/p11scope/notices/licenses/rust-1.99.1",
    "/usr/share/doc/p11scope/notices/licenses/rust-1.99.1/licenses",
    "/usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20",
    "/usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20/licenses",
    "/usr/share/doc/p11scope/notices/licenses/upstream",
]
SHARED_PREFIXES = ["/", "/usr", "/usr/bin", "/usr/share", "/usr/share/doc"]
# dpkg -L spells the filesystem root "/." (rpm lists payload entries only).
DEB_OWNED_ROOT = "/."
OWNED_FILES = [
    "/usr/bin/p11scope",
    "/usr/bin/p11scope-discover",
    "/usr/share/doc/p11scope/COPYRIGHT",
]


def owned_paths():
    fmt = os.environ["SIM_FORMAT"]
    if fmt == "deb":
        paths = [DEB_OWNED_ROOT] + SHARED_PREFIXES[1:] + OWNED_FILES + WART_11_RPM
    else:
        paths = ["/usr/share/doc/p11scope"] + OWNED_FILES
    sys.stdout.write("\n".join(paths) + "\n")
    return 0


def uninstall_package():
    state = state_dir()
    try:
        installed = (state / "installed-version").read_text().strip()
    except OSError:
        return 1
    side = "old" if installed == "0.7.1" else "new"
    if control(f"fail-uninstall-{side}"):
        return 1
    fake = Path(os.environ["SIM_FAKE_ROOT"])
    fmt = os.environ["SIM_FORMAT"]
    # The 11-dir wart is old-phase rpm only: 0.7.1 left it, while the
    # new packages own every doc subdir and uninstall clean (removing
    # the whole tree, including any wart the old phase left behind).
    if fmt == "rpm" and side == "old":
        for entry in WART_11_RPM:
            if control(f"drop-wart-{side}") and entry.endswith("/upstream"):
                continue
            (fake / entry.lstrip("/")).mkdir(parents=True, exist_ok=True)
        if control(f"leftover-extra-{side}"):
            (fake / "usr/share/doc/p11scope/EXTRA").mkdir(parents=True, exist_ok=True)
    if fmt == "rpm" and side == "new":
        shutil.rmtree(fake / "usr/share/doc/p11scope", ignore_errors=True)
    if control(f"leftover-file-{side}"):
        target = fake / "usr/share/doc/p11scope/STRAY"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("stray")
    if not control(f"keep-binary-{side}"):
        Path(os.environ["SIM_P11SCOPE_BIN"]).unlink(missing_ok=True)
    (state / "installed-version").write_text("")
    return 0


def query_version():
    try:
        version = (state_dir() / "installed-version").read_text().strip()
    except OSError:
        return 1
    side = "old" if version == "0.7.1" else "new"
    if control(f"query-{side}-missing"):
        return 1
    version = control_text(f"query-{side}-version") or version
    sys.stdout.write(version)
    return 0


def main():
    name = Path(sys.argv[0]).name
    args = sys.argv[1:]
    if name == "dpkg-deb":
        print(package_version(args[1]))
        return 0
    if name == "dpkg-query":
        if "-L" in args:
            return owned_paths()
        return query_version()
    if name == "dpkg":
        if args and args[0] == "-r":
            return uninstall_package()
        return install_package(args[-1])
    if name == "rpm":
        if "-qp" in args:
            print(package_version(args[-1]))
            return 0
        if "-ql" in args:
            return owned_paths()
        if "-q" in args:
            return query_version()
        if "-e" in args:
            return uninstall_package()
        return install_package(args[-1])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''

MOCK_SHA256SUM = r'''#!/usr/bin/env python3
import hashlib
import os
import sys
from pathlib import Path

path = sys.argv[1]
old_pkg = os.environ.get("SIM_OLD_PKG", "")
if old_pkg and path == old_pkg:
    tampered = (Path(os.environ["SIM_STATE_DIR"]) / "tamper-old-package").exists()
    digest = "0" * 64 if tampered else os.environ["SIM_OLD_PIN"]
    print(digest + "  " + path)
    raise SystemExit(0)
state = Path(os.environ["SIM_STATE_DIR"])
try:
    installed = (state / "installed-version").read_text().strip()
except OSError:
    installed = ""
side = "old" if installed == "0.7.1" else "new"
name = Path(path).name
if name.startswith("gate5-canary-"):
    kind = "recovery"
elif name.startswith("operator-report-"):
    kind = "report"
else:
    kind = ""
empty = bool(kind) and (
    (state / f"sha-empty-{kind}-{side}").exists()
    or (state / f"sha-empty-{kind}-both").exists()
)
if empty:
    print("  " + path)
else:
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    print(f"{digest}  {path}")
'''


def write_gate5_mockbin(mockbin: Path) -> None:
    mockbin.mkdir()
    write_executable(mockbin / "id", "#!/bin/sh\nprintf '0\\n'\n")
    for name in ("dpkg-deb", "dpkg", "dpkg-query", "rpm"):
        write_executable(mockbin / name, MOCK_PACKAGE_TOOL)
    write_executable(mockbin / "sha256sum", MOCK_SHA256SUM)
    real_find = shutil.which("find") or "/usr/bin/find"
    write_executable(
        mockbin / "find",
        "#!/bin/sh\n"
        'if [ -f "${SIM_STATE_DIR}/find-fails" ]; then exit 1; fi\n'
        'if [ "${2:-}" = "-type" ] && [ -f "${SIM_STATE_DIR}/find-fails-dirs" ]; then exit 1; fi\n'
        'if [ "${2:-}" != "-type" ] && [ -f "${SIM_STATE_DIR}/find-fails-stray" ]; then exit 1; fi\n'
        f'exec {shlex.quote(real_find)} "$@"\n',
    )


def run_gate5_simulation(format_name="deb", old_version="0.7.1", new_version="0.7.2", controls=None):
    """Run gate5's production main flow against a typed fake package root.

    The seam is shell-internal sourcing, not a production environment override:
    the script still defaults to /usr/bin/p11scope whenever executed normally.
    The fake package manager installs a fake binary into the test-only path
    assigned after sourcing, so every sequencing and comparison statement in
    the gate body executes behaviorally without touching the host.
    """
    controls = controls or {}
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        mockbin = base / "mockbin"
        state = base / "state"
        workdir = base / "work"
        recovery = base / "recovery"
        fakeroot = base / "fakeroot"
        binary = base / "root" / "p11scope"
        state.mkdir()
        fakeroot.mkdir()
        write_gate5_mockbin(mockbin)
        suffix = "deb" if format_name == "deb" else "rpm"
        old = base / f"old.{suffix}"
        new = base / f"new.{suffix}"
        old.write_text(f"version={old_version}\n")
        new.write_text(f"version={new_version}\n")
        for name, content in controls.items():
            (state / name).write_text(content)
        runner = base / "run-simulated-gate.sh"
        runner.write_text(
            "#!/bin/bash\n"
            "set -eu\n"
            f"export PATH={shlex.quote(str(mockbin))}:\"$PATH\"\n"
            f"export SIM_STATE_DIR={shlex.quote(str(state))}\n"
            f"export SIM_WORKDIR={shlex.quote(str(workdir))}\n"
            f"export SIM_RECOVERY_DIR={shlex.quote(str(recovery))}\n"
            f"export SIM_P11SCOPE_BIN={shlex.quote(str(binary))}\n"
            f"export SIM_FAKE_ROOT={shlex.quote(str(fakeroot))}\n"
            f"export SIM_FIXTURE_DIR={shlex.quote(str(ROOT / 'tests/fixtures/upgrade'))}\n"
            f"export SIM_OLD_PKG={shlex.quote(str(old))}\n"
            f"export SIM_OLD_PIN={shlex.quote(artifact_pin(f'v071-{format_name}'))}\n"
            f"export SIM_FORMAT={shlex.quote(format_name)}\n"
            "P11SCOPE_GATE5_SOURCE_ONLY=1\n"
            f". {shlex.quote(str(GATE5))}\n"
            'P11SCOPE_BIN="$SIM_P11SCOPE_BIN"\n'
            'recovery_dir() { printf \'%s\' "$SIM_RECOVERY_DIR"; }\n'
            'package_fs_root() { printf \'%s\' "$SIM_FAKE_ROOT"; }\n'
            'if [ -f "$SIM_STATE_DIR/no-find-bin" ]; then find_bin() { return 1; }; fi\n'
            f"main --format {shlex.quote(format_name)}"
            f" --old {shlex.quote(str(old))}"
            f" --new {shlex.quote(str(new))}"
            f" --workdir {shlex.quote(str(workdir))}\n"
        )
        completed = subprocess.run(
            ["bash", str(runner)], capture_output=True, text=True, timeout=20
        )
        result_path = workdir / "gate5-result.json"
        result = json.loads(result_path.read_text()) if result_path.exists() else None
        return completed.returncode, completed.stderr, result


def q5(value=""):
    return types.SimpleNamespace(returncode=0, stdout=value, stderr="")


class UpgradeGate6Harness:
    """Synthetic typed-input harness for gate6 run_gate wiring."""

    def __init__(self, gate6):
        self.gate6 = gate6

    @staticmethod
    def base_inventory():
        return substantive_inventory()

    @staticmethod
    def ten_ledgered_rows(doc, edge_count=48):
        """Grow the fixture's single caller row into ten measured rows.

        Row pids 4242..4251 match the harness default ledger, so admission
        passes by default and every scenario exercises its own check.
        """
        template_caller = copy.deepcopy(doc["callers"][0])
        template_edge = copy.deepcopy(doc["edges"][0])
        for index in range(1, LEDGER_CHILD_COUNT):
            caller = copy.deepcopy(template_caller)
            caller["id"] = f"c{index}"
            caller["pid"] = template_caller["pid"] + index
            doc["callers"].append(caller)
            edge = copy.deepcopy(template_edge)
            edge["caller"] = f"c{index}"
            doc["edges"].append(edge)
        for edge in doc["edges"]:
            edge["entries"]["observation"] = "observed"
            edge["entries"]["count"] = edge_count
            edge["entries"]["coverage"]["state"] = "counted"
            edge["entries"]["coverage"]["lossy"] = False
            edge["entries"]["coverage"]["reason"] = None
            edge["entries"]["coverage"]["since_ns"] = 110
            edge["entries"]["saturated"] = False
            edge["entries"]["first_seen_ns"] = 110
            edge["entries"]["last_seen_ns"] = 190
        return doc

    @classmethod
    def good_old_doc(cls):
        return cls.ten_ledgered_rows(cls.base_inventory())

    @classmethod
    def good_new_doc(cls):
        doc = cls.ten_ledgered_rows(cls.base_inventory())
        budgets = doc["budgets"]
        budgets["callers"].update(
            {"late_refused": 0, "retired": 0, "retired_with_calls": 0}
        )
        budgets["departed_use"] = {"identities_dropped": 0, "mech_overflow": 0}
        budgets["edges"].update({"folded": 0, "folded_entries": 0})
        budgets["instances"].update({"folded": 0})
        budgets["native_departed"] = {
            "exec_prune_overflow": 0,
            "pair_dropped_base": 0,
            "pair_dropped_rows": 0,
            "pair_prune_overflow": 0,
        }
        doc["modules"][0]["departed_use"] = {
            "callers": 1,
            "edges": 1,
            "entries": {
                "count": 0,
                "coverage": {
                    # Coherent measured fold: the one folded edge was
                    # counted (observed with zero entries), so the
                    # positive flow exercises the measured path.
                    "counted": 1,
                    "first_min_ns": None,
                    "lossy": 0,
                    "pid_exit": 0,
                    "since_min_ns": None,
                    "unknown": {},
                    "until_max_ns": None,
                    "watched_no_use": 0,
                    "witnessed": 0,
                },
                "first_min_ns": None,
                "forwarding": 0,
                "in_flight": 0,
                "last_max_ns": None,
                "logical": 0,
                "observation": {},
                "saturated": 0,
            },
            "first_ns": 100,
            "folded_instances": [],
            "folded_instances_dropped": 0,
            "folded_instances_saturated": False,
            "identities": [
                {
                    "authority": "scan_pinned",
                    "caller": "c99",
                    "exe": {
                        "dev": 8,
                        "ino": 999,
                        "mtime_secs": 1700000000,
                        "mtime_nanos": 0,
                        "path": "/driver",
                    },
                    "exec_observed": True,
                    "first_seen_ns": 110,
                    "incarnation": 0,
                    "last_seen_ns": 190,
                    "lifecycle": "exited",
                    "lifecycle_reason": "process exited (pid names no live process)",
                    "metadata_status": None,
                    "pid": 4243,
                    "start_time": 987700,
                }
            ],
            "identities_dropped": 0,
            "identities_saturated": False,
            "instances": {
                "api_returns": 0,
                "api_returns_saturated_rows": 0,
                "first_min_ns": None,
                "folded": 0,
                "historical_only_returns": 0,
                "last_max_ns": None,
                "loss_reasons": {},
                "lossy_rows": 0,
                "null_reasons": 0,
                "observed": 0,
                "reasons": {},
                "retired": 0,
                "settled_live": 0,
                "uncertain": 0,
            },
            "mapping": {
                "evidence": {"deep_scan": 0, "maps_match": 0},
                "first_min_ns": 0,
                "interruptions": 0,
                "last_max_ns": 0,
                "reasons": {},
                "reasons_overflow": 0,
                "state": {"ended": 0, "mapped": 0, "uncertain": 0},
            },
            # Populated fold content in the shipped-schema shape: one
            # mechanism row plus the operations aggregate. B1 must allow
            # these paths from the schema, never from a pinned list.
            "mechanisms": [
                {
                    "calls": 0,
                    "errors": 0,
                    "evidence": {
                        "functions": ["C_Digest"],
                        "returns": [
                            {"name": "CKR_OK", "rv": 0, "rv_hex": "0x0"}
                        ],
                        "truncated": False,
                    },
                    "last_seen_ns": 0,
                    "mechanism": 592,
                    "mechanism_hex": "0x250",
                    "name": "CKM_SHA256",
                    "operations": [],
                }
            ],
            "mechanisms_overflow": {"calls": 0, "errors": 0, "mechs": 0},
            "operations": {
                "active": [],
                "calls": 0,
                "cancelled": 0,
                "completed": 0,
                "dropped": 0,
                "evidence": {
                    "async_duplicates": 0,
                    "async_evictions": 0,
                    "auth_state_ambiguities": 0,
                    "operation_state_imports": 0,
                    "semantic_capture_failures": 0,
                    "session_cancel_ambiguities": 0,
                    "session_cancel_unknown_flags": 0,
                    "state_reconciliations": 0,
                    "unmatched_closes": 0,
                },
                "failed": 0,
                "last_seen_ns": 0,
                "orphans": 0,
                "settled_active": [
                    {"category": "digest", "state": "open", "count": 0}
                ],
                "settled_active_overflow": 0,
                "settled_detached": 0,
                "settled_machines": 0,
                "settled_open": 0,
                "settled_pending": 0,
                "started": 0,
                "unknown": 0,
            },
            "semantics": {"labels": {}},
        }
        doc["observation"]["semantic_capture"].update(
            {"length_insert_failures": 0, "length_stash_mismatches": 0}
        )
        return doc

    @staticmethod
    def object_schema(live):
        # Wiring double only (explicitly open): strict shape is proven by
        # validator-level tests and the live gate on real schemas.
        reasons = ["none"] + ([LIVE_TEST_REASON] if live else [])
        return {"properties": {"reason": {"enum": reasons}}, "additionalProperties": True}

    @classmethod
    def object_schema_sets(cls, old_live=False, new_live=True):
        names = [f"schema-{version}" for version in ("v1", "v2", "v3", "v4", "v5")]
        return (
            {name: cls.object_schema(old_live) for name in names},
            {name: cls.object_schema(new_live) for name in names},
        )

    @staticmethod
    def write_schema_dirs(obs_names, old_dir, new_dir, old_schemas,
                          new_schemas, old_profile, new_profile):
        # Materialize delivered era dirs from the wiring doubles, so
        # the real loaders (not mocks) can read them back.
        for target, schemas, profile in (
            (old_dir, old_schemas, old_profile),
            (new_dir, new_schemas, new_profile),
        ):
            target = Path(target)
            target.mkdir(parents=True, exist_ok=True)
            payloads = list(schemas.values())
            for index, name in enumerate(obs_names):
                (target / Path(name).name).write_text(
                    json.dumps(payloads[index]))
            (target / "observed-profile-v3.schema.json").write_text(
                json.dumps(profile))

    @staticmethod
    def profile_schemas():
        # Wiring doubles only (explicitly open): strict shape is proven by
        # validator-level tests and the live gate on real schemas.
        old = {
            "properties": {"evidence": {"required": ["completeness"]}},
            "allOf": [
                {
                    "if": {"properties": {"lane": {"const": "profile"}}},
                    "then": {
                        "properties": {
                            "evidence": {"required": ["completeness"]}
                        }
                    },
                }
            ],
            "additionalProperties": True,
        }
        coupled = [
            "coverage_retired_slots",
            "pid_descendant_gaps_admitted",
            "member_stop_attached",
            "member_stop_unattached",
        ]
        new = {
            "properties": {
                "evidence": {
                    "required": ["completeness"]
                }
            },
            "allOf": [
                {
                    "if": {"properties": {"lane": {"const": "profile"}}},
                    "then": {
                        "properties": {
                            "evidence": {
                                "required": ["completeness"],
                                "dependentRequired": {
                                    field: [
                                        other for other in coupled
                                        if other != field
                                    ]
                                    for field in coupled
                                },
                            }
                        }
                    }
                }
            ],
            "additionalProperties": True,
        }
        return old, new

    @staticmethod
    def cbom(properties, bom_format="CycloneDX"):
        def count(name):
            try:
                return int(properties.get(name, "0"))
            except ValueError:
                return 0

        components = []
        for index in range(count("p11scope:applications")):
            components.append(
                {
                    "type": "application",
                    "bom-ref": f"p11scope:caller:{index}",
                    "name": f"application-{index}",
                }
            )
        for index in range(count("p11scope:providers")):
            components.append(
                {
                    "type": "library",
                    "bom-ref": f"p11scope:module:{index}",
                    "name": f"provider-{index}.so",
                }
            )
        for index in range(count("p11scope:algorithms")):
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"p11scope:mechanism:{index}",
                    "name": f"mechanism-{index}",
                }
            )
        for index in range(count("p11scope:keys")):
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"p11scope:key:{index}",
                    "name": f"key-{index}",
                }
            )
        dependencies = [
            {"ref": component["bom-ref"], "dependsOn": []}
            for component in components
        ]
        return {
            "bomFormat": bom_format,
            "specVersion": "1.6",
            "metadata": {
                "properties": [
                    {"name": name, "value": value} for name, value in properties.items()
                ]
            },
            "components": components,
            "dependencies": dependencies,
        }

    def fake_completed(self, command, rc=0, stdout="", stderr=""):
        return subprocess.CompletedProcess(command, rc, stdout=stdout, stderr=stderr)

    def default_run(self, command, timeout=120, **kwargs):
        del timeout, kwargs
        text_command = [str(part) for part in command]
        if "cbom" in text_command:
            source = Path(text_command[text_command.index("cbom") + 1])
            properties = {}
            if source.name == "injected-live-joint.json":
                injected = json.loads(source.read_text())
                properties = inventory_cbom_properties(injected)
                reason = injected["object_observations"]["reason"]
                properties["p11scope:object_observations"] = f"partial ({reason})"
            elif source.name == "v071-inventory.json":
                source_document = json.loads(source.read_text())
                if "observation" in source_document:
                    properties = inventory_cbom_properties(source_document)
            elif source.name == "v071-observed-profile.json":
                profile = json.loads(source.read_text())
                window = self.gate6.profile_window(profile)
                properties.update(
                    {
                        "p11scope:source_schema": "p11scope/observed-profile/v3",
                        "p11scope:window": window,
                        "p11scope:profile_note": (
                            "profile input: mechanisms are capture-global, without "
                            "caller, usage-edge or key linkage"
                        ),
                        "p11scope:completeness": "COMPLETE",
                        "p11scope:providers": "1",
                        "p11scope:algorithms": "1",
                        "p11scope:applications": "0",
                        "p11scope:keys": "0",
                        "p11scope:object_observations": "absent",
                        "p11scope:established_source_query": "0",
                        "p11scope:established_source_creation_success": "0",
                        "p11scope:established_source_unrecorded": "0",
                        "p11scope:callers_unknown_exe": "0",
                        "p11scope:mechanisms_unnamed": "0",
                        "p11scope:mechanisms_unknown_primitive": "0",
                        "p11scope:keys_unknown_size": "0",
                        "p11scope:keys_unknown_type": "0",
                    }
                )
            return self.fake_completed(
                command, stdout=json.dumps(self.cbom(properties))
            )
        if "diff" in text_command:
            index = text_command.index("diff")
            before = json.loads(Path(text_command[index + 1]).read_text())
            after = json.loads(Path(text_command[index + 2]).read_text())
            if "scope" in before and "scope" in after:
                document = valid_diff_document(before, after)
            else:
                document = {
                    "schema": "p11scope/inventory-diff/v1",
                    "application_changes": [],
                    "module_path_changes": [],
                }
            return self.fake_completed(command, stdout=json.dumps(document))
        return self.fake_completed(command, rc=2, stderr="unexpected command")

    def run_faulted(self, fault, command, timeout=120, **kwargs):
        text_command = [str(part) for part in command]
        cbom_source = ""
        if "cbom" in text_command:
            cbom_source = Path(text_command[text_command.index("cbom") + 1]).name
        if fault == "cbom-old-rc" and cbom_source == "v071-inventory.json":
            return self.fake_completed(command, rc=1, stderr="injected cbom failure")
        if fault == "diff-old-new-rc" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] != text_command[index + 2]:
                return self.fake_completed(command, rc=1, stderr="injected diff failure")
        completed = self.default_run(command, timeout=timeout, **kwargs)
        document = None
        if completed.stdout:
            try:
                document = json.loads(completed.stdout)
            except json.JSONDecodeError:
                document = None
        if document is None:
            return completed
        if fault == "cbom-old-sparse" and cbom_source == "v071-inventory.json":
            document = {"bomFormat": "CycloneDX", "metadata": {"properties": []}}
        elif fault == "diff-zero-sparse" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] == text_command[index + 2]:
                document = {
                    "schema": "p11scope/inventory-diff/v1",
                    "application_changes": [],
                    "module_path_changes": [],
                }
        elif fault == "diff-new-sparse" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] != text_command[index + 2]:
                document = {
                    "schema": "p11scope/inventory-diff/v1",
                    "application_changes": [{"change": "expected"}],
                    "module_path_changes": [],
                }
        elif fault == "b2-sparse-cbom" and cbom_source == "injected-live-joint.json":
            document = {
                "bomFormat": "CycloneDX",
                "metadata": {
                    "properties": [
                        {
                            "name": "p11scope:object_observations",
                            "value": "partial (live_joint_feed_absent)",
                        }
                    ]
                },
            }
        elif fault == "b3-sparse-cbom" and cbom_source == "v071-observed-profile.json":
            properties = document["metadata"]["properties"]
            document = {"bomFormat": "CycloneDX", "metadata": {"properties": properties}}
        elif fault == "cbom-old-bad-format" and cbom_source == "v071-inventory.json":
            document["bomFormat"] = "wrong"
        elif fault == "diff-zero-wrong-schema" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] == text_command[index + 2]:
                document["schema"] = "other"
        elif fault == "diff-new-wrong-schema" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] != text_command[index + 2]:
                document["schema"] = "other"
        elif fault == "diff-new-lifecycle" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] != text_command[index + 2]:
                document["application_changes"][0]["changes"].append("lifecycle")
        elif fault == "diff-new-lifecycle-prefold" and "diff" in text_command:
            index = text_command.index("diff")
            if text_command[index + 1] != text_command[index + 2]:
                document["application_changes"][0]["changes"].append("lifecycle")
                document["limitations"].append("pre_fold_before")
        elif fault == "b2-wrong-render" and cbom_source == "injected-live-joint.json":
            for prop in document["metadata"]["properties"]:
                if prop["name"] == "p11scope:object_observations":
                    prop["value"] = "partial (bogus_reason)"
        elif fault == "b3-wrong-render" and cbom_source == "v071-observed-profile.json":
            for prop in document["metadata"]["properties"]:
                if prop["name"] == "p11scope:window":
                    prop["value"] = "wrong-window"
        return self.fake_completed(command, stdout=json.dumps(document))

    def execute(
        self,
        *,
        fault=None,
        old_doc=None,
        new_doc=None,
        missing_old_binary=False,
        generate_error="",
        module_present=True,
        object_old_live=False,
        object_new_live=True,
        profile_schema_mutator=None,
        profile_fixture_shape_valid=True,
        verify_pins=False,
        tamper_fixture=False,
        old_ledger_spec=None,
        new_ledger_spec=None,
        bad_schema_path=False,
        new_inventory_schema=None,
        new_diff_schema=None,
        old_schema_dir=None,
        new_schema_dir=None,
        real_schema_dirs=False,
    ):
        gate6 = self.gate6
        old_doc = copy.deepcopy(old_doc) if old_doc is not None else self.good_old_doc()
        new_doc = copy.deepcopy(new_doc) if new_doc is not None else self.good_new_doc()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            workdir = base / "work"
            workdir.mkdir()
            old_binary = base / "old-p11scope"
            new_binary = base / "new-p11scope"
            if not missing_old_binary:
                write_executable(old_binary, "#!/bin/sh\nexit 2\n")
            write_executable(new_binary, "#!/bin/sh\nexit 2\n")
            if new_inventory_schema is None:
                new_inventory_schema = (
                    ROOT / "docs/schema/inventory-v1.schema.json"
                )
            if bad_schema_path:
                new_inventory_schema = base / "missing-schema.json"
            if new_diff_schema is None:
                new_diff_schema = (
                    ROOT / "docs/schema/inventory-diff-v1.schema.json"
                )
            if old_schema_dir is None:
                old_schema_dir = base / "old-schema"
            if new_schema_dir is None:
                new_schema_dir = base / "new-schema"
            args = types.SimpleNamespace(
                old_binary=old_binary,
                new_binary=new_binary,
                new_inventory_schema=new_inventory_schema,
                new_diff_schema=new_diff_schema,
                old_schema_dir=old_schema_dir,
                new_schema_dir=new_schema_dir,
            )
            result = gate6.initial_result()
            old_schemas, new_schemas = self.object_schema_sets(
                old_live=object_old_live, new_live=object_new_live
            )
            old_profile, new_profile = self.profile_schemas()
            if profile_schema_mutator:
                old_profile, new_profile = profile_schema_mutator(old_profile, new_profile)
            if real_schema_dirs:
                self.write_schema_dirs(
                    gate6.object_observation_schema_names(),
                    old_schema_dir, new_schema_dir, old_schemas,
                    new_schemas, old_profile, new_profile)

            def fake_generate(binary, output, module):
                del module
                if generate_error:
                    return generate_error
                is_old = binary == old_binary
                document = old_doc if is_old else new_doc
                output.write_text(json.dumps(document))
                spec = old_ledger_spec if is_old else new_ledger_spec
                if spec is None:
                    spec = {
                        "pids": [
                            row.get("pid")
                            for row in document.get("callers", [])
                            if isinstance(row, dict)
                        ]
                    }
                spec = dict(spec)
                if not spec.pop("absent", False):
                    pids = spec.pop("pids", [])
                    write_ledger_dir(
                        gate6.ledger_dir_for(output), n=len(pids),
                        pids=pids, **spec)
                return ""

            fixture_path = gate6.PROFILE_FIXTURE
            if not profile_fixture_shape_valid:
                fixture_doc = json.loads(gate6.PROFILE_FIXTURE.read_text())
                fixture_doc["capture"]["modules"] = []
                fixture_path = base / "v071-observed-profile.json"
                fixture_path.write_text(json.dumps(fixture_doc))
            if tamper_fixture:
                fixture_path = base / "v071-observed-profile.json"
                fixture_path.write_text(
                    gate6.PROFILE_FIXTURE.read_text() + " "
                )

            def fake_run(command, timeout=120, **kwargs):
                if fault:
                    return self.run_faulted(fault, command, timeout=timeout, **kwargs)
                return self.default_run(command, timeout=timeout, **kwargs)

            patches = [
                mock.patch.object(
                    gate6,
                    "find_provider_module",
                    return_value="/fake/libsofthsm2.so" if module_present else None,
                ),
                mock.patch.object(gate6, "generate_scan_report", side_effect=fake_generate),
                mock.patch.object(gate6, "generate_manifest", return_value=""),
                mock.patch.object(gate6, "run", side_effect=fake_run),
                mock.patch.object(gate6, "PROFILE_FIXTURE", fixture_path),
            ]
            if not real_schema_dirs:
                patches.extend([
                    mock.patch.object(
                        gate6,
                        "load_object_observation_schemas",
                        return_value=(old_schemas, new_schemas),
                    ),
                    mock.patch.object(
                        gate6,
                        "load_profile_schemas",
                        return_value=(old_profile, new_profile),
                    ),
                ])
            if not verify_pins:
                patches.append(
                    mock.patch.object(gate6, "verify_artifact_pin", return_value="")
                )
            with contextlib.ExitStack() as stack:
                for patcher in patches:
                    stack.enter_context(patcher)
                with contextlib.redirect_stdout(io.StringIO()):
                    try:
                        code = gate6.run_gate(args, workdir, result)
                    except gate6.GateFailure:
                        code = 1
            return code, result


LIVE_TEST_REASON = "live_joint_feed_absent"


class UpgradeGate5ContractTests(unittest.TestCase):
    def run_gate5(self, *args, env=None):
        return subprocess.run(
            ["bash", str(GATE5), *args],
            capture_output=True,
            text=True,
            timeout=20,
            env=env,
        )

    def test_gate5_rejects_bad_format(self):
        r = self.run_gate5("--format", "bogus")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--format", r.stderr)

    def test_gate5_missing_option_values_are_usage_errors(self):
        for option in ("--format", "--old", "--new", "--workdir"):
            with self.subTest(option=option):
                r = self.run_gate5(option)
                self.assertEqual(r.returncode, 2)
                self.assertIn(f"{option} requires a value", r.stderr)

    def test_gate5_bare_self_test_defaults_to_a_temp_dir(self):
        # --self-test takes an optional dir (wiring contract pins the
        # bare form); bare runs green, valued still wins.
        r = self.run_gate5("--self-test")
        self.assertEqual(r.returncode, 0, r.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            r = self.run_gate5("--self-test", tmp)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_gate5_self_test_cannot_combine_with_gate_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self.run_gate5("--self-test", tmp, "--format", "deb")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--self-test cannot be combined with gate arguments", r.stderr)

    def test_gate5_requires_gate_arguments(self):
        r = self.run_gate5("--format", "deb")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--old/--new/--workdir required", r.stderr)

    def test_gate5_source_only_environment_cannot_bypass_normal_execution(self):
        env = dict(os.environ, P11SCOPE_GATE5_SOURCE_ONLY="1")
        r = self.run_gate5("--format", "bogus", env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--format", r.stderr)

    def test_gate5_refuses_valid_args_without_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = base / "old.pkg"
            new = base / "new.pkg"
            old.write_bytes(b"old")
            new.write_bytes(b"new")
            workdir = base / "work"
            mockbin = base / "mockbin"
            mockbin.mkdir()
            write_executable(mockbin / "id", "#!/bin/sh\nprintf '1000\n'\n")
            env = dict(os.environ, PATH=f"{mockbin}:{os.environ['PATH']}")
            r = self.run_gate5(
                "--format", "deb",
                "--old", str(old),
                "--new", str(new),
                "--workdir", str(workdir),
                env=env,
            )
            self.assertEqual(r.returncode, 2)
            self.assertIn("must run as root", r.stderr)
            self.assertFalse(workdir.exists(), "refusal must happen before any install state")

    def test_gate5_self_test_emits_exact_typed_results(self):
        expected_keys = {
            "gate",
            "format",
            "status",
            "old_package",
            "new_package",
            "binary",
            "old_version",
            "new_version",
            "old_package_version",
            "new_package_version",
            "old_installed_package_version",
            "new_installed_package_version",
            "doctor_old_rc",
            "doctor_new_rc",
            "doctor_rcs_equal",
            "capture_old_rc",
            "capture_new_rc",
            "canary_recovery_sha_before",
            "canary_recovery_sha_after",
            "canary_report_sha_before",
            "canary_report_sha_after",
            "canary_survived",
            "old_leftover_dirs",
            "new_leftover_dirs",
            "fail_reason",
            "synthetic",
        }
        with tempfile.TemporaryDirectory() as tmp:
            r = self.run_gate5("--self-test", tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            passed = json.loads((Path(tmp) / "gate5-result.json").read_text())
            mismatch = json.loads((Path(tmp) / "gate5-result-mismatch.json").read_text())
            doctor_mismatch = json.loads(
                (Path(tmp) / "gate5-result-doctor-mismatch.json").read_text()
            )
            empty_hash = json.loads((Path(tmp) / "gate5-result-empty-hash.json").read_text())
        self.assertEqual(set(passed), expected_keys)
        self.assertEqual(set(mismatch), expected_keys)
        self.assertEqual(set(doctor_mismatch), expected_keys)
        self.assertEqual(set(empty_hash), expected_keys)
        self.assertEqual(passed["gate"], 5)
        self.assertEqual(passed["binary"], "/usr/bin/p11scope")
        self.assertEqual(passed["status"], "pass")
        self.assertEqual(passed["old_installed_package_version"], "0.7.1")
        self.assertEqual(passed["new_installed_package_version"], "0.7.2")
        self.assertIs(passed["doctor_rcs_equal"], True)
        self.assertIs(passed["canary_survived"], True)
        self.assertIs(passed["synthetic"], True)
        self.assertEqual(len(passed["canary_recovery_sha_before"]), 64)
        self.assertEqual(passed["old_leftover_dirs"], ["/w/old-a", "/w/old-b"])
        self.assertEqual(passed["new_leftover_dirs"], [])
        self.assertIs(mismatch["canary_survived"], False)
        self.assertNotEqual(
            mismatch["canary_report_sha_before"], mismatch["canary_report_sha_after"]
        )
        self.assertIs(doctor_mismatch["doctor_rcs_equal"], False)
        self.assertNotEqual(doctor_mismatch["doctor_old_rc"], doctor_mismatch["doctor_new_rc"])
        self.assertEqual(empty_hash["canary_recovery_sha_before"], "")
        self.assertEqual(empty_hash["canary_recovery_sha_after"], "")
        self.assertIs(empty_hash["canary_survived"], False)


WART_11_RPM = [
    "/usr/share/doc/p11scope",
    "/usr/share/doc/p11scope/LICENSES",
    "/usr/share/doc/p11scope/notices",
    "/usr/share/doc/p11scope/notices/licenses",
    "/usr/share/doc/p11scope/notices/licenses/cargo",
    "/usr/share/doc/p11scope/notices/licenses/package-files",
    "/usr/share/doc/p11scope/notices/licenses/rust-1.99.1",
    "/usr/share/doc/p11scope/notices/licenses/rust-1.99.1/licenses",
    "/usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20",
    "/usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20/licenses",
    "/usr/share/doc/p11scope/notices/licenses/upstream",
]


class UpgradeGate5SimulationTests(unittest.TestCase):
    def test_simulated_upgrade_passes_for_both_package_formats(self):
        for format_name in ("deb", "rpm"):
            with self.subTest(format=format_name):
                controls = {}
                if format_name == "rpm":
                    controls = {"doctor-old-rc": "1", "doctor-new-rc": "1"}
                rc, stderr, result = run_gate5_simulation(format_name, controls=controls)
                self.assertEqual(rc, 0, stderr)
                self.assertIsNotNone(result)
                self.assertEqual(result["status"], "pass")
                self.assertIs(result["synthetic"], False)
                self.assertEqual(result["format"], format_name)
                self.assertEqual(result["old_version"], "0.7.1")
                self.assertEqual(result["new_version"], "0.7.2")
                self.assertEqual(result["old_package_version"], "0.7.1")
                self.assertEqual(result["new_package_version"], "0.7.2")
                self.assertEqual(result["old_installed_package_version"], "0.7.1")
                self.assertEqual(result["new_installed_package_version"], "0.7.2")
                self.assertIs(result["doctor_rcs_equal"], True)
                self.assertEqual(result["capture_old_rc"], 0)
                self.assertEqual(result["capture_new_rc"], 0)
                self.assertIs(result["canary_survived"], True)
                self.assertEqual(len(result["canary_recovery_sha_before"]), 64)
                self.assertEqual(
                    result["canary_recovery_sha_before"],
                    result["canary_recovery_sha_after"],
                )
                self.assertEqual(
                    result["canary_report_sha_before"],
                    result["canary_report_sha_after"],
                )
                if format_name == "rpm":
                    self.assertEqual(result["old_leftover_dirs"], WART_11_RPM)
                    self.assertEqual(result["new_leftover_dirs"], [])
                else:
                    self.assertEqual(result["old_leftover_dirs"], [])
                    self.assertEqual(result["new_leftover_dirs"], [])

    def test_simulated_wrong_package_negative_is_exact_for_both_formats(self):
        for format_name in ("deb", "rpm"):
            with self.subTest(format=format_name):
                rc, stderr, result = run_gate5_simulation(format_name, new_version="0.7.1")
                self.assertEqual(rc, 1, stderr)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(
                    result["fail_reason"],
                    "new package is version '0.7.1', expected '0.7.2'",
                )

    def test_simulated_negative_controls_fail_with_exact_typed_reasons(self):
        scenarios = [
            (
                "old metadata empty",
                {},
                {"metadata-old-empty": ""},
                "old package metadata version empty",
            ),
            (
                "new metadata empty",
                {},
                {"metadata-new-empty": ""},
                "new package metadata version empty",
            ),
            (
                "missing old installed binary",
                {},
                {"skip-binary-old": ""},
                "installed old binary missing at {binary}",
            ),
            (
                "missing new installed binary",
                {},
                {"skip-binary-new": ""},
                "installed new binary missing at {binary}",
            ),
            (
                "old package manager missing",
                {},
                {"query-old-missing": ""},
                "package manager does not list old p11scope",
            ),
            (
                "new package manager missing",
                {},
                {"query-new-missing": ""},
                "package manager does not list new p11scope",
            ),
            (
                "wrong_old_metadata",
                {"old_version": "0.7.2"},
                {},
                "old package is version '0.7.2', expected 0.7.1",
            ),
            (
                "fail_old_install",
                {},
                {"fail-old-install": ""},
                "old install failed (see install-old.log)",
            ),
            (
                "wrong_old_binary_version",
                {},
                {"binary-old-version": "0.7.2"},
                "old version is '0.7.2', expected 0.7.1",
            ),
            (
                "old_package_manager_mismatch",
                {},
                {"query-old-version": "0.7.0"},
                "old package manager version is '0.7.0', expected '0.7.1'",
            ),
            (
                "old doctor invalid",
                {},
                {"doctor-old-rc": "2"},
                "old doctor rc=2",
            ),
            (
                "old doctor missing line",
                {},
                {"doctor-old-no-line": ""},
                "old doctor output has no Doctor line",
            ),
            (
                "old capture rc",
                {},
                {"capture-old-rc": "1"},
                "old capture rc=1",
            ),
            (
                "old capture schema",
                {},
                {"capture-old-wrong-schema": ""},
                "old capture report failed typed validation: inventory schema: $.schema: value 'wrong/schema' is not const 'p11scope/inventory/v1'",
            ),
            (
                "old capture sparse",
                {},
                {"capture-old-sparse": ""},
                "old capture report failed typed validation: inventory schema: $: required property 'budgets' is missing",
            ),
            (
                "empty recovery hash before",
                {},
                {"sha-empty-recovery-old": ""},
                "recovery canary hash empty before upgrade",
            ),
            (
                "empty report hash before",
                {},
                {"sha-empty-report-old": ""},
                "saved-report canary hash empty before upgrade",
            ),
            (
                "fail_new_install",
                {},
                {"fail-new-install": ""},
                "upgrade to new failed (see install-new.log)",
            ),
            (
                "wrong_new_binary_version",
                {},
                {"binary-new-version": "0.7.1"},
                "new version is '0.7.1', expected '0.7.2'",
            ),
            (
                "new doctor invalid",
                {},
                {"doctor-new-rc": "2"},
                "new doctor rc=2",
            ),
            (
                "new doctor missing line",
                {},
                {"doctor-new-no-line": ""},
                "new doctor output has no Doctor line",
            ),
            (
                "doctor flip",
                {},
                {"doctor-new-rc": "1"},
                "doctor rc flipped 0->1",
            ),
            (
                "new capture rc",
                {},
                {"capture-new-rc": "1"},
                "new capture rc=1",
            ),
            (
                "new capture schema",
                {},
                {"capture-new-wrong-schema": ""},
                "new capture report failed typed validation: inventory schema: $.schema: value 'wrong/schema' is not const 'p11scope/inventory/v1'",
            ),
            (
                "new capture sparse",
                {},
                {"capture-new-sparse": ""},
                "new capture report failed typed validation: inventory schema: $: required property 'budgets' is missing",
            ),
            (
                "empty recovery hash after",
                {},
                {"sha-empty-recovery-new": ""},
                "recovery canary hash empty after upgrade",
            ),
            (
                "empty report hash after",
                {},
                {"sha-empty-report-new": ""},
                "saved-report canary hash empty after upgrade",
            ),
            (
                "corrupt recovery canary",
                {},
                {"corrupt-recovery-on-new": ""},
                "recovery canary changed across upgrade",
            ),
            (
                "corrupt report canary",
                {},
                {"corrupt-report-on-new": ""},
                "saved-report canary changed across upgrade",
            ),
            (
                "new package manager mismatch",
                {},
                {"query-new-version": "0.7.1"},
                "package manager version is '0.7.1', expected '0.7.2'",
            ),
            (
                "old uninstall rc",
                {},
                {"fail-uninstall-old": ""},
                "old uninstall failed (see uninstall-old.log)",
            ),
            (
                "old binary survives uninstall",
                {},
                {"keep-binary-old": ""},
                "installed binary survived old uninstall",
            ),
            (
                "old leftover file",
                {},
                {"leftover-file-old": ""},
                "old uninstall left unexpected content: /usr/share/doc/p11scope/STRAY",
            ),
            (
                "new leftover file",
                {},
                {"leftover-file-new": ""},
                "new uninstall left unexpected content: /usr/share/doc/p11scope/STRAY",
            ),
            (
                "old package tampered",
                {},
                {"tamper-old-package": ""},
                f"refused: old deb package sha256 mismatch: got {'0' * 64}, "
                f"want {artifact_pin('v071-deb')}",
            ),
        ]
        for name, kwargs, controls, expected_reason in scenarios:
            with self.subTest(name=name):
                rc, stderr, result = run_gate5_simulation(
                    "deb", controls=controls, **kwargs
                )
                self.assertEqual(rc, 1, stderr)
                self.assertIsNotNone(result, stderr)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(
                    result["fail_reason"],
                    expected_reason.format(binary=result["binary"]),
                )

    def test_simulated_rpm_uninstall_negatives_fail_with_exact_typed_reasons(self):
        want = " ".join(WART_11_RPM)
        extra = " ".join([WART_11_RPM[0], "/usr/share/doc/p11scope/EXTRA"] + WART_11_RPM[1:])
        missing = " ".join(w for w in WART_11_RPM if not w.endswith("/upstream"))
        scenarios = [
            (
                "old uninstall rc",
                {"fail-uninstall-old": ""},
                "old uninstall failed (see uninstall-old.log)",
            ),
            (
                "old leftover file",
                {"leftover-file-old": ""},
                "old uninstall left unexpected content: /usr/share/doc/p11scope/STRAY",
            ),
            (
                "old leftover extra dir",
                {"leftover-extra-old": ""},
                f"old uninstall leftovers differ: got [{extra}] want [{want}]",
            ),
            (
                "old missing wart dir",
                {"drop-wart-old": ""},
                f"old uninstall leftovers differ: got [{missing}] want [{want}]",
            ),
            (
                "new leftover file",
                {"leftover-file-new": ""},
                "new uninstall left unexpected content: /usr/share/doc/p11scope/STRAY",
            ),
            (
                "old package tampered",
                {"tamper-old-package": ""},
                f"refused: old rpm package sha256 mismatch: got {'0' * 64}, "
                f"want {artifact_pin('v071-rpm')}",
            ),
        ]
        for name, controls, expected_reason in scenarios:
            with self.subTest(name=name):
                rc, stderr, result = run_gate5_simulation("rpm", controls=controls)
                self.assertEqual(rc, 1, stderr)
                self.assertIsNotNone(result, stderr)
                self.assertEqual(result["status"], "fail")
                self.assertEqual(result["fail_reason"], expected_reason)

    def test_simulated_missing_find_refuses_with_typed_reason(self):
        rc, stderr, result = run_gate5_simulation("rpm", controls={"no-find-bin": ""})
        self.assertEqual(rc, 1, stderr)
        self.assertIsNotNone(result, stderr)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(
            result["fail_reason"],
            "refused: find is missing, cannot probe old uninstall leftovers",
        )

    def test_simulated_probe_failure_refuses_with_typed_reason(self):
        rc, stderr, result = run_gate5_simulation("rpm", controls={"find-fails": ""})
        self.assertEqual(rc, 1, stderr)
        self.assertIsNotNone(result, stderr)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(
            result["fail_reason"],
            "old uninstall leftover probe failed for /usr/share/doc/p11scope",
        )

    def test_simulated_dir_probe_failure_refuses_with_typed_reason(self):
        rc, stderr, result = run_gate5_simulation("rpm", controls={"find-fails-dirs": ""})
        self.assertEqual(rc, 1, stderr)
        self.assertIsNotNone(result, stderr)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(
            result["fail_reason"],
            "old uninstall leftover probe failed for /usr/share/doc/p11scope",
        )

    def test_simulated_stray_probe_failure_refuses_with_typed_reason(self):
        rc, stderr, result = run_gate5_simulation("rpm", controls={"find-fails-stray": ""})
        self.assertEqual(rc, 1, stderr)
        self.assertIsNotNone(result, stderr)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(
            result["fail_reason"],
            "old uninstall leftover probe failed for /usr/share/doc/p11scope",
        )


# Nullable/omitted schema-site sweep: every schema site the serializers
# can emit as null (or omit) must carry a guard that a null-carrying (or
# omitting) document exercises. The walker re-derives the site list from
# the covered schemas on every run, so a newly added nullable/optional
# site is swept automatically. Each test reverts every site in memory
# and requires the mutant to fail with a site-attributed error, while a
# non-null-at-site twin still passes (a surgical revert, not schema
# corruption). A row fails loudly if no base document can host it.
_SCHEMA_PATTERN_VALUES = {
    "^$|^[a-f0-9]{64}$": "",
    "^[a-f0-9]{64}$": "0" * 64,
    "^c[0-9]+$": "c0",
    "^m[0-9]+$": "m0",
    "^i[0-9]+$": "i0",
}


def _resolve_pointer(schema, reference):
    """Follow one local JSON-pointer schema reference."""
    assert reference.startswith("#/"), reference
    node = schema
    for segment in reference[2:].split("/"):
        segment = segment.replace("~1", "/").replace("~0", "~")
        node = node[int(segment)] if isinstance(node, list) else node[segment]
    return node


def _pointer_steps(reference):
    """Compact walker steps for one local reference pointer."""
    segments = reference[2:].split("/")
    steps = []
    index = 0
    while index < len(segments):
        segment = segments[index]
        if segment == "$defs":
            steps.append(("$defs", segments[index + 1]))
            index += 2
        elif segment == "properties":
            steps.append((segments[index + 1],))
            index += 2
        elif segment in ("items", "additionalProperties"):
            steps.append((segment,))
            index += 1
        elif segment in ("anyOf", "oneOf", "allOf"):
            steps.append((segment, int(segments[index + 1])))
            index += 2
        else:
            steps.append((segment,))
            index += 1
    return tuple(steps)


def _node_nullable(node):
    """Whether one schema node accepts JSON null (any clause).

    A null enum entry counts only when the type check lets null reach
    it: the validator rejects a mistyped instance before consulting
    the enum, so a string-typed enum carrying null accepts nothing.
    """
    node_type = node.get("type", "?")
    if isinstance(node_type, list) and "null" in node_type:
        return True
    if isinstance(node.get("anyOf"), list) and any(
            arm.get("type") == "null" for arm in node["anyOf"]):
        return True
    if isinstance(node.get("enum"), list) and None in node["enum"]:
        return ("type" not in node or node["type"] == "null"
                or (isinstance(node_type, list) and "null" in node_type))
    return False


def _walk_nullable_sites(node, schema=None, doc_steps=(), schema_steps=(),
                           rows=None, chain=()):
    """Every (nullable|optional) site as document/schema step paths.

    Document steps use ("key",) and ("items",); schema steps add
    ("anyOf"|"oneOf"|"allOf", index) arms and ("$defs", name) entries.
    Local $ref nodes resolve to their target (document steps continue
    through the use site); the chain guards recursive references.
    Kinds: "null" (a null type, anyOf arm or live enum entry) or "opt"
    (absent from the parent required list).
    """
    if rows is None:
        rows = []
    if not isinstance(node, dict):
        return rows
    if "$ref" in node and isinstance(node["$ref"], str):
        assert schema is not None
        target = _resolve_pointer(schema, node["$ref"])
        if id(target) in chain:
            return rows
        _walk_nullable_sites(
            target, schema, doc_steps, _pointer_steps(node["$ref"]),
            rows, chain + (id(target),))
        return rows
    if isinstance(node.get("properties"), dict):
        required = set(node.get("required", []))
        for key, value in node["properties"].items():
            if not isinstance(value, dict):
                continue
            if _node_nullable(value):
                value_type = value.get("type", "?")
                rows.append({
                    "doc": doc_steps + ((key,),),
                    "schema": schema_steps + ((key,),),
                    "kind": "null",
                    "null_type": (isinstance(value_type, list)
                                  and "null" in value_type),
                    "null_any": (
                        isinstance(value.get("anyOf"), list) and any(
                            arm.get("type") == "null"
                            for arm in value["anyOf"])),
                    "null_enum": (
                        isinstance(value.get("enum"), list)
                        and None in value["enum"]),
                })
            if key not in required:
                rows.append({
                    "doc": doc_steps + ((key,),),
                    "schema": schema_steps + ((key,),),
                    "kind": "opt",
                })
            _walk_nullable_sites(
                value, schema, doc_steps + ((key,),),
                schema_steps + ((key,),), rows, chain)
    for key in ("items", "additionalProperties"):
        if isinstance(node.get(key), dict):
            _walk_nullable_sites(
                node[key], schema, doc_steps + ((key,),),
                schema_steps + ((key,),), rows, chain)
    for key in ("anyOf", "oneOf", "allOf"):
        if isinstance(node.get(key), list):
            for index, value in enumerate(node[key]):
                if isinstance(value, dict):
                    _walk_nullable_sites(
                        value, schema, doc_steps,
                        schema_steps + ((key, index),), rows, chain)
    return rows


def _schema_node(schema, steps):
    """Navigate schema steps (properties/items/arms/$defs) to one node."""
    node = schema
    for step in steps:
        if len(step) == 2 and step[0] == "$defs":
            node = node["$defs"][step[1]]
        elif len(step) == 2 and step[0] in ("anyOf", "oneOf", "allOf"):
            node = node[step[0]][step[1]]
        elif step[0] in ("items", "additionalProperties"):
            node = node[step[0]]
        else:
            node = node["properties"][step[0]]
    return node


def _minimal_value(node, schema=None, allow_null=True):
    """A minimal value valid against one schema node (graft filler).

    Nullable nodes graft as None when allowed; otherwise the first
    const/enum arm, an allOf merge, a pattern-matching string, a
    minimum-sized array, or the required-keys object. Local $refs
    resolve through the owning schema. Unknown shapes graft as None
    and fail loudly on validation when wrong.
    """
    if not isinstance(node, dict):
        return None
    if "$ref" in node and isinstance(node["$ref"], str):
        assert schema is not None
        return _minimal_value(
            _resolve_pointer(schema, node["$ref"]), schema, allow_null)
    if "const" in node:
        return copy.deepcopy(node["const"])
    if isinstance(node.get("enum"), list) and node["enum"]:
        values = node["enum"] if allow_null else [
            value for value in node["enum"] if value is not None]
        return copy.deepcopy(values[0]) if values else None
    if _node_nullable(node) and allow_null:
        return None
    node_type = node.get("type", "?")
    if isinstance(node_type, list):
        node_type = next(
            (name for name in node_type if name != "null"), "null")
    if "allOf" in node:
        merged, scalar = {}, None
        own = {key: value for key, value in node.items() if key != "allOf"}
        candidates = [_minimal_value(own, schema, allow_null)]
        candidates.extend(
            _minimal_value(part, schema, allow_null)
            for part in node["allOf"] if isinstance(part, dict))
        for candidate in candidates:
            if isinstance(candidate, dict):
                merged.update(candidate)
            elif candidate is not None and scalar is None:
                scalar = candidate
        return merged if merged or scalar is None else scalar
    if node_type == "?" and "anyOf" in node:
        arms = [arm for arm in node["anyOf"] if arm.get("type") != "null"]
        return _minimal_value(arms[0], schema, allow_null) if arms else None
    if node_type == "null":
        return None
    if node_type == "object":
        return {
            key: _minimal_value(node["properties"][key], schema)
            for key in node.get("required", [])
        }
    if node_type == "array":
        items = node.get("items")
        if not isinstance(items, dict):
            return []
        return [_minimal_value(items, schema, allow_null)
                for _ in range(max(node.get("minItems", 0), 0))]
    if node_type == "integer":
        return max(node.get("minimum", 0), 0)
    if node_type == "number":
        return float(max(node.get("minimum", 0), 0))
    if node_type == "string":
        pattern = node.get("pattern")
        if pattern:
            return _SCHEMA_PATTERN_VALUES[pattern]
        return ""
    if node_type == "boolean":
        return False
    return None


def _resolve_anyof(node):
    """Descend through a bare anyOf to its first non-null arm."""
    while (isinstance(node, dict) and "anyOf" in node
           and "properties" not in node and "items" not in node):
        arms = [arm for arm in node["anyOf"] if arm.get("type") != "null"]
        if not arms:
            break
        node = arms[0]
    return node


def _ensure_ancestors(document, schema, steps, base=None):
    """Graft missing (or null) ancestor containers along document steps.

    Schema navigation starts at base (a $defs entry for def-rooted
    rows, else the schema root); $refs still resolve through the full
    schema. Returns False on a shape conflict (a scalar where a
    container must go, or an additionalProperties map the sweep does
    not address).
    """
    node, schema_node = document, base if base is not None else schema
    for step in steps:
        while (isinstance(schema_node, dict) and "$ref" in schema_node
               and isinstance(schema_node["$ref"], str)):
            schema_node = _resolve_pointer(schema, schema_node["$ref"])
        schema_node = _resolve_anyof(schema_node)
        if step[0] == "items":
            if not isinstance(node, list):
                return False
            if not node:
                node.append(_minimal_value(
                    schema_node.get("items", {}), schema, allow_null=False))
            node = node[0]
            schema_node = schema_node.get("items", {})
        elif step[0] == "additionalProperties":
            return False
        else:
            if not isinstance(node, dict):
                return False
            if step[0] not in node or node[step[0]] is None:
                node[step[0]] = _minimal_value(
                    schema_node.get("properties", {}).get(step[0], {}),
                    schema, allow_null=False)
            node = node[step[0]]
            schema_node = schema_node.get("properties", {}).get(step[0], {})
    return True


def _holders(document, steps):
    """Every container addressed by steps, expanding arrays fully."""
    nodes = [document]
    for step in steps:
        if step[0] == "items":
            expanded = []
            for node in nodes:
                if not isinstance(node, list):
                    return None
                expanded.extend(node)
            nodes = expanded
        elif step[0] == "additionalProperties":
            return None
        else:
            descended = []
            for node in nodes:
                if not isinstance(node, dict) or step[0] not in node:
                    return None
                descended.append(node[step[0]])
            nodes = descended
    return nodes


def _site_id(row):
    return "/".join(
        "items[0]" if step == ("items",) else step[0] for step in row["doc"])


def _schema_site_id(steps):
    """Render schema steps (with $defs and combinator arms) as one id."""
    parts = []
    for step in steps:
        if step == ("items",):
            parts.append("items[0]")
        elif (len(step) == 2 and isinstance(step[0], str)
              and step[0] in ("anyOf", "oneOf", "allOf")):
            parts.append(f"{step[0]}[{step[1]}]")
        elif len(step) == 2 and step[0] == "$defs":
            parts.append(f"$defs/{step[1]}")
        else:
            parts.append(step[0])
    return "/".join(parts)


def _revert_site(schema, row):
    """Drop one site's null clauses (or require one optional key)."""
    node = _schema_node(schema, row["schema"])
    if row["kind"] == "null":
        node_type = node.get("type", "?")
        if isinstance(node_type, list) and "null" in node_type:
            rest = [name for name in node_type if name != "null"]
            node["type"] = rest[0] if len(rest) == 1 else rest
        if isinstance(node.get("anyOf"), list):
            node["anyOf"] = [
                arm for arm in node["anyOf"] if arm.get("type") != "null"]
        if isinstance(node.get("enum"), list) and None in node["enum"]:
            node["enum"] = [value for value in node["enum"]
                            if value is not None]
    else:
        parent = _schema_node(schema, row["schema"][:-1])
        parent.setdefault("required", []).append(row["schema"][-1][0])


def _inventory_sweep_bases(row):
    """Base documents ordered to host this row with least grafting."""
    names = {step[0] for step in row["doc"]} - {"items"}
    if "attach" in names:
        return ("v071-inventory-native.json", "v071-inventory-keyops.json",
                "v072-inventory-churn.json", None)
    if "departed_use" in names:
        return ("v072-inventory-churn.json", "v071-inventory-native.json",
                "v071-inventory-keyops.json", None)
    if names & {"mechanisms", "operations"}:
        return ("v071-inventory-keyops.json", "v072-inventory-churn.json",
                "v071-inventory-native.json", None)
    return ("v071-inventory-native.json", "v072-inventory-churn.json",
            "v071-inventory-keyops.json", None)


_OBJECT_OBSERVATIONS_SCHEMA_FILES = {
    1: "inventory-v1-object-observations.schema.json",
    **{version: "inventory-v1-object-observations-v"
        f"{version}.schema.json" for version in range(2, 10)},
}

# Every shipped JSON schema, mapped to its sweep coverage. "sweep"
# files must have a committed site row for every nullable/optional
# node the independent scan finds (root and every $defs entry); "out"
# files are explicitly out of this class with a reason. A new schema
# file fails here until it is classified.
_SCHEMA_SWEEP_SCOPE = {
    "inventory-v1.schema.json": ("sweep", "inv"),
    "inventory-diff-v1.schema.json": ("sweep", "diff"),
    "inventory-v1-object-observations.schema.json": ("sweep", "oov1"),
    **{f"inventory-v1-object-observations-v{version}.schema.json":
       ("sweep", f"oov{version}") for version in range(2, 10)},
    "observed-profile-v3.schema.json": (
        "out", "separate profile/metrics family; consumer aid, own suite"),
    "bom-1.6.schema.json": (
        "out", "vendored upstream CycloneDX; must never mutate"),
    "jsf-0.82.schema.json": (
        "out", "vendored upstream CycloneDX sibling"),
    "spdx.schema.json": (
        "out", "vendored upstream CycloneDX sibling"),
}


def _scan_file_sites(schema, keep_combinators):
    """Independently list every nullable/optional site in one file.

    Unlike the sweep walker this follows no $refs: it visits every
    node of the raw file tree (root, combinator arms and every $defs
    entry), so a subtree the walker cannot reach still shows up here.
    Returns (site ids, visited $defs names).
    """
    sites = []
    defs_seen = set()

    def visit(node, segments, id_steps):
        if isinstance(node, dict):
            if (len(segments) >= 2 and segments[0] == "$defs"
                    and segments[1] not in ("properties", "items")):
                defs_seen.add(segments[1])
            if isinstance(node.get("properties"), dict):
                required = node.get("required", [])
                required = set(required) if isinstance(required, list) else set()
                for key, value in node["properties"].items():
                    if isinstance(value, dict) and _node_nullable(value):
                        sites.append(("null", id_steps + [(key,)]))
                    if key not in required:
                        sites.append(("opt", id_steps + [(key,)]))
            for key, value in node.items():
                if key in ("anyOf", "oneOf", "allOf") and isinstance(value, list):
                    for index, arm in enumerate(value):
                        sub = (id_steps + [(key, index)] if keep_combinators
                               else id_steps)
                        visit(arm, segments + [key, str(index)], sub)
                elif key == "$defs" and isinstance(value, dict):
                    for name, entry in value.items():
                        visit(entry, segments + [key, name],
                              id_steps + [(("$defs", name))])
                elif isinstance(value, (dict, list)):
                    visit(value, segments + [key],
                          id_steps + ([(key,)] if key not in ("properties",)
                                      else []))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                visit(value, segments + [str(index)], id_steps)

    visit(schema, [], [])
    rendered = []
    for kind, steps in sites:
        parts = []
        for step in steps:
            if step == ("items",):
                parts.append("items[0]")
            elif (len(step) == 2 and isinstance(step[0], str)
                  and step[0] in ("anyOf", "oneOf", "allOf")):
                parts.append(f"{step[0]}[{step[1]}]")
            elif len(step) == 2 and step[0] == "$defs":
                parts.append(f"$defs/{step[1]}")
            else:
                parts.append(step[0])
        rendered.append((kind, "/".join(parts)))
    return rendered, defs_seen

_OO_GOLDEN_SECTIONS = {
    1: "object-observations.json",
    5: "object-observations-v5.json",
    6: "object-observations-v6.json",
}


def _unreferenced_defs(schema):
    """$defs entries no $ref in the file points to, in file order."""
    used = set()

    def visit(node):
        if isinstance(node, dict):
            reference = node.get("$ref")
            if isinstance(reference, str) and reference.startswith("#/$defs/"):
                used.add(reference.split("/")[2])
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(schema)
    defs = schema.get("$defs", {})
    return {name: defs[name] for name in defs if name not in used}


def _dedup_oo_rows(rows):
    """Collapse walker rows by schema node, keeping every use doc path."""
    grouped = {}
    for row in rows:
        key = (row["kind"], row["schema"])
        grouped.setdefault(key, []).append(row)
    deduped = []
    for (kind, schema_steps), group in grouped.items():
        ordered = list(dict.fromkeys(row["doc"] for row in group))
        deduped.append({"kind": kind, "schema": schema_steps,
                        "docs": ordered,
                        "defroot": group[0].get("defroot")})
    return deduped


def _oo_allof_arms(parent):
    """Every object arm of an allOf discriminated union."""
    arms = []
    for part in parent.get("allOf", []):
        if isinstance(part, dict) and "anyOf" in part:
            arms.extend(arm for arm in part["anyOf"]
                        if isinstance(arm, dict))
        elif isinstance(part, dict):
            arms.append(part)
    return arms


def _sweep_oo_host(version, schema):
    """One sweep host section per object-observations version.

    Versions with committed populated sections reuse them (the v1/v5/v6
    goldens, the v4 keyops capture, the v8 provider golden's inner
    section); versions without one graft a minimal section from the
    schema root.
    """
    if version in _OO_GOLDEN_SECTIONS:
        name = _OO_GOLDEN_SECTIONS[version]
        if name not in _SWEEP_FIXTURE_CACHE:
            _SWEEP_FIXTURE_CACHE[name] = json.loads(
                (ROOT / "tests/fixtures/key-operations" / name).read_text())
        return copy.deepcopy(_SWEEP_FIXTURE_CACHE[name])
    if version == 4:
        return _sweep_inventory_base(
            "v071-inventory-keyops.json")["object_observations"]
    if version == 8:
        name = "provider-observations-v8.json"
        if name not in _SWEEP_FIXTURE_CACHE:
            _SWEEP_FIXTURE_CACHE[name] = json.loads(
                (ROOT / "tests/fixtures/key-operations" / name).read_text())
        return copy.deepcopy(
            _SWEEP_FIXTURE_CACHE[name]["provider_observations"])
    return _minimal_value(schema, schema)


def _sweep_oo_def_host(version, defname):
    """Host objects for unreferenced-$defs rows, by (version, def).

    v8 provider_info rows host on the v8 golden's per-module provider
    rows. Any future unreferenced definition fails loudly until it
    gets an explicit host here.
    """
    if (version, defname) == (8, "provider_info"):
        name = "provider-observations-v8.json"
        if name not in _SWEEP_FIXTURE_CACHE:
            _SWEEP_FIXTURE_CACHE[name] = json.loads(
                (ROOT / "tests/fixtures/key-operations" / name).read_text())
        return [
            copy.deepcopy(module["provider_info"])
            for module in _SWEEP_FIXTURE_CACHE[name]["modules"]
            if "provider_info" in module
        ]
    raise AssertionError(
        f"no sweep host for unreferenced $defs/{defname} in v{version}")


_SWEEP_FIXTURE_CACHE = {}


def _sweep_inventory_base(name):
    """One sweep base document: a cached upgrade fixture, or None for the
    substantive scan-system double."""
    if name is None:
        return substantive_inventory()
    if name not in _SWEEP_FIXTURE_CACHE:
        _SWEEP_FIXTURE_CACHE[name] = json.loads(
            (ROOT / "tests/fixtures/upgrade" / name).read_text())
    return copy.deepcopy(_SWEEP_FIXTURE_CACHE[name])




# Pinned nullable/optional site inventory for the two top-level schemas:
# the exact site ids the walker must find in inventory-v1 and
# inventory-diff-v1. A guard removal (dropped null clause, newly
# required key) or addition changes the walked set and fails the sweep
# until this list is updated with its review-visible delta. Regenerate
# from the schemas with the walker.
_EXPECTED_SWEEP_SITES = frozenset({
    "diff:null:/after/budgets/inventory_attach_modules",
    "diff:null:/after/budgets/inventory_endpoints",
    "diff:null:/after/budgets/inventory_endpoints/refused",
    "diff:null:/after/budgets/native_preadmission",
    "diff:null:/after/evidence/callers/items[0]/image/exe",
    "diff:null:/after/evidence/callers/items[0]/image/exe/path",
    "diff:null:/after/evidence/callers/items[0]/lifecycle_reason",
    "diff:null:/after/evidence/callers/items[0]/start_time",
    "diff:null:/after/evidence/edges/items[0]/coverage",
    "diff:null:/after/evidence/edges/items[0]/coverage/detail",
    "diff:null:/after/evidence/edges/items[0]/coverage/first_ns",
    "diff:null:/after/evidence/edges/items[0]/coverage/lossy",
    "diff:null:/after/evidence/edges/items[0]/coverage/reason",
    "diff:null:/after/evidence/edges/items[0]/coverage/since_ns",
    "diff:null:/after/evidence/edges/items[0]/coverage/until_ns",
    "diff:null:/after/evidence/edges/items[0]/entries/first_seen_ns",
    "diff:null:/after/evidence/edges/items[0]/entries/last_seen_ns",
    "diff:null:/after/evidence/edges/items[0]/mapping/evidence",
    "diff:null:/after/evidence/edges/items[0]/mapping/reason",
    "diff:null:/after/evidence/modules/items[0]/admission/class",
    "diff:null:/after/evidence/modules/items[0]/admission/endpoints",
    "diff:null:/after/evidence/modules/items[0]/admission/history",
    "diff:null:/after/evidence/modules/items[0]/departed_use",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/exe_dev",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/exe_ino",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/exe_path",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/lifecycle_reason",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/metadata_status",
    "diff:null:/after/evidence/modules/items[0]/departed_use/identities/items[0]/start_time",
    "diff:null:/after/evidence/modules/items[0]/departed_use/mechanisms/items[0]/name",
    "diff:null:/after/evidence/modules/items[0]/departed_use/operations",
    "diff:null:/after/evidence/modules/items[0]/identity/build_id",
    "diff:null:/after/evidence/modules/items[0]/identity/sha256",
    "diff:null:/after/evidence/modules/items[0]/identity/source",
    "diff:null:/after/evidence/modules/items[0]/unbound_use",
    "diff:null:/after/evidence/modules/items[0]/unbound_use/executables/items[0]/exe",
    "diff:null:/after/gaps/items[0]/budget",
    "diff:null:/after/gaps/items[0]/caller",
    "diff:null:/after/gaps/items[0]/module",
    "diff:null:/after/gaps/items[0]/pid",
    "diff:null:/after/loss_evidence/lifecycle",
    "diff:null:/after/loss_evidence/native_witnesses",
    "diff:null:/after/observation/attach",
    "diff:null:/after/observation/attach/fallback",
    "diff:null:/after/observation/attach/scope_filter",
    "diff:null:/after/observation/lane",
    "diff:null:/after/observation/lifecycle",
    "diff:null:/after/observation/native_witnesses",
    "diff:null:/after/observation/retirement",
    "diff:null:/after/observation/settlement",
    "diff:null:/after/pid_namespace",
    "diff:null:/after/refusals/budget_counters/callers",
    "diff:null:/after/refusals/budget_counters/edges",
    "diff:null:/after/refusals/budget_counters/endpoints",
    "diff:null:/after/refusals/budget_counters/inventory_attach_modules",
    "diff:null:/after/refusals/budget_counters/inventory_endpoints",
    "diff:null:/after/refusals/budget_counters/modules",
    "diff:null:/after/refusals/budget_counters/native_preadmission",
    "diff:null:/after/refusals/budget_counters/semantic_state",
    "diff:null:/before/budgets/inventory_attach_modules",
    "diff:null:/before/budgets/inventory_endpoints",
    "diff:null:/before/budgets/inventory_endpoints/refused",
    "diff:null:/before/budgets/native_preadmission",
    "diff:null:/before/evidence/callers/items[0]/image/exe",
    "diff:null:/before/evidence/callers/items[0]/image/exe/path",
    "diff:null:/before/evidence/callers/items[0]/lifecycle_reason",
    "diff:null:/before/evidence/callers/items[0]/start_time",
    "diff:null:/before/evidence/edges/items[0]/coverage",
    "diff:null:/before/evidence/edges/items[0]/coverage/detail",
    "diff:null:/before/evidence/edges/items[0]/coverage/first_ns",
    "diff:null:/before/evidence/edges/items[0]/coverage/lossy",
    "diff:null:/before/evidence/edges/items[0]/coverage/reason",
    "diff:null:/before/evidence/edges/items[0]/coverage/since_ns",
    "diff:null:/before/evidence/edges/items[0]/coverage/until_ns",
    "diff:null:/before/evidence/edges/items[0]/entries/first_seen_ns",
    "diff:null:/before/evidence/edges/items[0]/entries/last_seen_ns",
    "diff:null:/before/evidence/edges/items[0]/mapping/evidence",
    "diff:null:/before/evidence/edges/items[0]/mapping/reason",
    "diff:null:/before/evidence/modules/items[0]/admission/class",
    "diff:null:/before/evidence/modules/items[0]/admission/endpoints",
    "diff:null:/before/evidence/modules/items[0]/admission/history",
    "diff:null:/before/evidence/modules/items[0]/departed_use",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/exe_dev",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/exe_ino",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/exe_path",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/lifecycle_reason",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/metadata_status",
    "diff:null:/before/evidence/modules/items[0]/departed_use/identities/items[0]/start_time",
    "diff:null:/before/evidence/modules/items[0]/departed_use/mechanisms/items[0]/name",
    "diff:null:/before/evidence/modules/items[0]/departed_use/operations",
    "diff:null:/before/evidence/modules/items[0]/identity/build_id",
    "diff:null:/before/evidence/modules/items[0]/identity/sha256",
    "diff:null:/before/evidence/modules/items[0]/identity/source",
    "diff:null:/before/evidence/modules/items[0]/unbound_use",
    "diff:null:/before/evidence/modules/items[0]/unbound_use/executables/items[0]/exe",
    "diff:null:/before/gaps/items[0]/budget",
    "diff:null:/before/gaps/items[0]/caller",
    "diff:null:/before/gaps/items[0]/module",
    "diff:null:/before/gaps/items[0]/pid",
    "diff:null:/before/loss_evidence/lifecycle",
    "diff:null:/before/loss_evidence/native_witnesses",
    "diff:null:/before/observation/attach",
    "diff:null:/before/observation/attach/fallback",
    "diff:null:/before/observation/attach/scope_filter",
    "diff:null:/before/observation/lane",
    "diff:null:/before/observation/lifecycle",
    "diff:null:/before/observation/native_witnesses",
    "diff:null:/before/observation/retirement",
    "diff:null:/before/observation/settlement",
    "diff:null:/before/pid_namespace",
    "diff:null:/before/refusals/budget_counters/callers",
    "diff:null:/before/refusals/budget_counters/edges",
    "diff:null:/before/refusals/budget_counters/endpoints",
    "diff:null:/before/refusals/budget_counters/inventory_attach_modules",
    "diff:null:/before/refusals/budget_counters/inventory_endpoints",
    "diff:null:/before/refusals/budget_counters/modules",
    "diff:null:/before/refusals/budget_counters/native_preadmission",
    "diff:null:/before/refusals/budget_counters/semantic_state",
    "diff:null:/module_path_changes/items[0]/after/items[0]/sha256",
    "diff:null:/module_path_changes/items[0]/before/items[0]/sha256",
    "diff:null:/unresolved/items[0]/caller",
    "diff:null:/unresolved/items[0]/module",
    "diff:null:/unresolved/items[0]/observation",
    "diff:opt:/after/gap_links_dropped",
    "diff:opt:/before/gap_links_dropped",
    "diff:opt:/module_path_changes/items[0]/after/items[0]/sha256",
    "diff:opt:/module_path_changes/items[0]/before/items[0]/sha256",
    "diff:opt:/unresolved/items[0]/caller",
    "diff:opt:/unresolved/items[0]/module",
    "diff:opt:/unresolved/items[0]/observation",
    "inv:null:/budgets/native_preadmission",
    "inv:null:/callers/items[0]/image/exe",
    "inv:null:/callers/items[0]/image/exe/path",
    "inv:null:/callers/items[0]/image/exec_id",
    "inv:null:/callers/items[0]/image/task_cookie",
    "inv:null:/callers/items[0]/launched_by/items[0]/exe",
    "inv:null:/callers/items[0]/launched_by/items[0]/start_time",
    "inv:null:/callers/items[0]/launched_by_gap",
    "inv:null:/callers/items[0]/launched_by_unit",
    "inv:null:/callers/items[0]/lifecycle_reason",
    "inv:null:/callers/items[0]/metadata/cgroup/directory_inode",
    "inv:null:/callers/items[0]/metadata/cgroup/mount_context",
    "inv:null:/callers/items[0]/metadata/cgroup/reason",
    "inv:null:/callers/items[0]/metadata/cgroup/source",
    "inv:null:/callers/items[0]/metadata/container/id",
    "inv:null:/callers/items[0]/metadata/container/reason",
    "inv:null:/callers/items[0]/metadata/container/runtime",
    "inv:null:/callers/items[0]/metadata/container/source",
    "inv:null:/callers/items[0]/metadata/pod/reason",
    "inv:null:/callers/items[0]/metadata/pod/source",
    "inv:null:/callers/items[0]/metadata/pod/uid",
    "inv:null:/callers/items[0]/metadata/reason",
    "inv:null:/callers/items[0]/metadata/sample_ended_ns",
    "inv:null:/callers/items[0]/metadata/sample_started_ns",
    "inv:null:/callers/items[0]/metadata/validity",
    "inv:null:/callers/items[0]/start_time",
    "inv:null:/edges/items[0]/entries/coverage",
    "inv:null:/edges/items[0]/entries/coverage/detail",
    "inv:null:/edges/items[0]/entries/coverage/first_ns",
    "inv:null:/edges/items[0]/entries/coverage/lossy",
    "inv:null:/edges/items[0]/entries/coverage/reason",
    "inv:null:/edges/items[0]/entries/coverage/since_ns",
    "inv:null:/edges/items[0]/entries/coverage/until_ns",
    "inv:null:/edges/items[0]/entries/first_seen_ns",
    "inv:null:/edges/items[0]/entries/last_seen_ns",
    "inv:null:/edges/items[0]/mapping/reason",
    "inv:null:/edges/items[0]/mechanisms",
    "inv:null:/edges/items[0]/mechanisms/items[0]/evidence/returns/items[0]/name",
    "inv:null:/edges/items[0]/mechanisms/items[0]/name",
    "inv:null:/edges/items[0]/operations",
    "inv:null:/gaps/items[0]/budget",
    "inv:null:/gaps/items[0]/caller",
    "inv:null:/gaps/items[0]/module",
    "inv:null:/gaps/items[0]/pid",
    "inv:null:/instances/items[0]/reason",
    "inv:null:/modules/items[0]/admission/class",
    "inv:null:/modules/items[0]/admission/endpoints",
    "inv:null:/modules/items[0]/admission/history",
    "inv:null:/modules/items[0]/departed_use",
    "inv:null:/modules/items[0]/departed_use/entries/coverage/first_min_ns",
    "inv:null:/modules/items[0]/departed_use/entries/coverage/since_min_ns",
    "inv:null:/modules/items[0]/departed_use/entries/coverage/until_max_ns",
    "inv:null:/modules/items[0]/departed_use/entries/first_min_ns",
    "inv:null:/modules/items[0]/departed_use/entries/last_max_ns",
    "inv:null:/modules/items[0]/departed_use/identities/items[0]/exe",
    "inv:null:/modules/items[0]/departed_use/identities/items[0]/exe/path",
    "inv:null:/modules/items[0]/departed_use/identities/items[0]/lifecycle_reason",
    "inv:null:/modules/items[0]/departed_use/identities/items[0]/metadata_status",
    "inv:null:/modules/items[0]/departed_use/identities/items[0]/start_time",
    "inv:null:/modules/items[0]/departed_use/instances/first_min_ns",
    "inv:null:/modules/items[0]/departed_use/instances/last_max_ns",
    "inv:null:/modules/items[0]/departed_use/mapping/first_min_ns",
    "inv:null:/modules/items[0]/departed_use/mapping/last_max_ns",
    "inv:null:/modules/items[0]/departed_use/mechanisms",
    "inv:null:/modules/items[0]/departed_use/mechanisms/items[0]/evidence/returns/items[0]/name",
    "inv:null:/modules/items[0]/departed_use/mechanisms/items[0]/name",
    "inv:null:/modules/items[0]/departed_use/operations",
    "inv:null:/modules/items[0]/identity/build_id",
    "inv:null:/modules/items[0]/identity/sha256",
    "inv:null:/modules/items[0]/identity/source",
    "inv:null:/modules/items[0]/initialize/last_error_rv",
    "inv:null:/modules/items[0]/initialize/last_error_rv/name",
    "inv:null:/modules/items[0]/provider_info/description",
    "inv:null:/modules/items[0]/provider_info/manufacturer",
    "inv:null:/modules/items[0]/unbound_use",
    "inv:null:/modules/items[0]/unbound_use/executables/items[0]/exe",
    "inv:null:/notes/items[0]/caller",
    "inv:null:/notes/items[0]/module",
    "inv:null:/notes/items[0]/pid",
    "inv:null:/observation/attach/fallback",
    "inv:null:/observation/attach/scope_filter",
    "inv:null:/observation/identity/fallback",
    "inv:null:/observation/semantic_capture/final_drain",
    "inv:null:/prearm/items[0]/attached_at_ns",
    "inv:null:/prearm/items[0]/identity/sha256",
    "inv:null:/prearm/items[0]/watch",
    "inv:null:/prearm/items[0]/watch/since_ns",
    "inv:null:/provider_observations/tokens/items[0]/manufacturer",
    "inv:null:/provider_observations/tokens/items[0]/model",
    "inv:null:/semantic_edges/items[0]/api_returns/count",
    "inv:null:/semantic_edges/items[0]/entries/count",
    "inv:null:/semantic_edges/items[0]/mechanisms",
    "inv:null:/semantic_edges/items[0]/mechanisms/items[0]/evidence/returns/items[0]/name",
    "inv:null:/semantic_edges/items[0]/mechanisms/items[0]/name",
    "inv:null:/semantic_edges/items[0]/operations",
    "inv:opt:/budgets/callers/late_refused",
    "inv:opt:/budgets/callers/retired",
    "inv:opt:/budgets/callers/retired_with_calls",
    "inv:opt:/budgets/departed_use",
    "inv:opt:/budgets/edges/folded",
    "inv:opt:/budgets/edges/folded_entries",
    "inv:opt:/budgets/instances/folded",
    "inv:opt:/budgets/native_departed",
    "inv:opt:/budgets/native_departed/pair_fold_memory_overflow",
    "inv:opt:/callers/items[0]/app_hint",
    "inv:opt:/callers/items[0]/launched_by/items[0]/exe_gap",
    "inv:opt:/callers/items[0]/launched_by/items[0]/folded",
    "inv:opt:/callers/items[0]/launched_by/items[0]/label",
    "inv:opt:/callers/items[0]/metadata",
    "inv:opt:/excluded_modules",
    "inv:opt:/instance_reload_not_excluded",
    "inv:opt:/joint_audit_subjects",
    "inv:opt:/modules/items[0]/departed_use",
    "inv:opt:/modules/items[0]/provider_info",
    "inv:opt:/modules/items[0]/provider_info/description_reason",
    "inv:opt:/modules/items[0]/provider_info/manufacturer_reason",
    "inv:opt:/notes",
    "inv:opt:/notes_suppressed",
    "inv:opt:/object_observations/unattributed",
    "inv:opt:/object_observations/unknown_key_operations/items[0]/mechanisms",
    "inv:opt:/observation/attach",
    "inv:opt:/observation/identity",
    "inv:opt:/observation/lane",
    "inv:opt:/observation/lifecycle",
    "inv:opt:/observation/retirement",
    "inv:opt:/observation/semantic_capture/length_insert_failures",
    "inv:opt:/observation/semantic_capture/length_stash_mismatches",
    "inv:opt:/observation/settlement",
    "inv:opt:/prearm/items[0]/unobserved_windows",
    "inv:opt:/prearm/items[0]/watch/changed",
    "inv:opt:/prearm/items[0]/watch/ended_by",
    "inv:opt:/prearm/items[0]/watch/until_ns",
    "inv:opt:/provider_observations",
    "inv:opt:/provider_observations/mechanisms/items[0]/instance",
    "inv:opt:/provider_observations/tokens/items[0]/instance",
    "inv:opt:/provider_observations/tokens/items[0]/manufacturer_reason",
    "inv:opt:/provider_observations/tokens/items[0]/model_reason",
    "inv:opt:/unmatched_excludes",
    "inv:opt:/unmatched_forwarding",
    "inv:opt:/unmatched_modules",
})



# Pinned nullable/optional site inventory for the versioned
# object-observations schemas (v1 base file plus v2-v9): the exact
# schema-node ids the walker must find. Ids name schema paths ($defs
# included) because one shared guard serves every referencing
# property. A guard removal or addition changes the walked set and
# fails the sweep until this list is updated with its review-visible
# delta. Regenerate from the schemas with the walker.
_EXPECTED_OO_SWEEP_SITES = frozenset({
    "oov1:null:$defs/metadata_field_class/value",
    "oov1:null:$defs/metadata_field_curve/value",
    "oov1:null:$defs/metadata_field_key_type/value",
    "oov1:null:$defs/metadata_field_modulus_bits/value",
    "oov1:null:$defs/metadata_field_token/value",
    "oov1:null:$defs/metadata_field_value_len/value",
    "oov1:null:$defs/object_row/attribution_reason",
    "oov1:null:$defs/object_row/birth",
    "oov1:null:$defs/object_row/creation",
    "oov1:null:$defs/object_row/label",
    "oov1:null:$defs/object_row/lifetime_reason",
    "oov2:null:$defs/metadata_field_class/value",
    "oov2:null:$defs/metadata_field_curve/value",
    "oov2:null:$defs/metadata_field_key_type/value",
    "oov2:null:$defs/metadata_field_modulus_bits/value",
    "oov2:null:$defs/metadata_field_token/value",
    "oov2:null:$defs/metadata_field_value_len/value",
    "oov2:null:$defs/object_row/attribution_reason",
    "oov2:null:$defs/object_row/birth",
    "oov2:null:$defs/object_row/creation",
    "oov2:null:$defs/object_row/label",
    "oov2:null:$defs/object_row/lifetime_reason",
    "oov3:null:$defs/metadata_field_class/value",
    "oov3:null:$defs/metadata_field_curve/value",
    "oov3:null:$defs/metadata_field_key_type/value",
    "oov3:null:$defs/metadata_field_modulus_bits/value",
    "oov3:null:$defs/metadata_field_token/value",
    "oov3:null:$defs/metadata_field_value_len/value",
    "oov3:null:$defs/object_row/attribution_reason",
    "oov3:null:$defs/object_row/birth",
    "oov3:null:$defs/object_row/creation",
    "oov3:null:$defs/object_row/label",
    "oov3:null:$defs/object_row/lifetime_reason",
    "oov4:null:$defs/metadata_field_class/value",
    "oov4:null:$defs/metadata_field_curve/value",
    "oov4:null:$defs/metadata_field_key_type/value",
    "oov4:null:$defs/metadata_field_modulus_bits/value",
    "oov4:null:$defs/metadata_field_token/value",
    "oov4:null:$defs/metadata_field_value_len/value",
    "oov4:null:$defs/object_row/attribution_reason",
    "oov4:null:$defs/object_row/birth",
    "oov4:null:$defs/object_row/creation",
    "oov4:null:$defs/object_row/label",
    "oov4:null:$defs/object_row/lifetime_reason",
    "oov5:null:$defs/metadata_field_class/value",
    "oov5:null:$defs/metadata_field_curve/value",
    "oov5:null:$defs/metadata_field_key_type/value",
    "oov5:null:$defs/metadata_field_modulus_bits/value",
    "oov5:null:$defs/metadata_field_parameter_set/value",
    "oov5:null:$defs/metadata_field_token/value",
    "oov5:null:$defs/metadata_field_value_len/value",
    "oov5:null:$defs/object_row/attribution_reason",
    "oov5:null:$defs/object_row/birth",
    "oov5:null:$defs/object_row/creation",
    "oov5:null:$defs/object_row/label",
    "oov5:null:$defs/object_row/lifetime_reason",
    "oov6:null:$defs/metadata_field_class/reason",
    "oov6:null:$defs/metadata_field_class/source",
    "oov6:null:$defs/metadata_field_class/value",
    "oov6:null:$defs/metadata_field_curve/reason",
    "oov6:null:$defs/metadata_field_curve/source",
    "oov6:null:$defs/metadata_field_curve/value",
    "oov6:null:$defs/metadata_field_key_type/reason",
    "oov6:null:$defs/metadata_field_key_type/source",
    "oov6:null:$defs/metadata_field_key_type/value",
    "oov6:null:$defs/metadata_field_modulus_bits/reason",
    "oov6:null:$defs/metadata_field_modulus_bits/source",
    "oov6:null:$defs/metadata_field_modulus_bits/value",
    "oov6:null:$defs/metadata_field_parameter_set/reason",
    "oov6:null:$defs/metadata_field_parameter_set/source",
    "oov6:null:$defs/metadata_field_parameter_set/value",
    "oov6:null:$defs/metadata_field_token/reason",
    "oov6:null:$defs/metadata_field_token/source",
    "oov6:null:$defs/metadata_field_token/value",
    "oov6:null:$defs/metadata_field_value_len/reason",
    "oov6:null:$defs/metadata_field_value_len/source",
    "oov6:null:$defs/metadata_field_value_len/value",
    "oov6:null:$defs/object_row/attribution_reason",
    "oov6:null:$defs/object_row/birth",
    "oov6:null:$defs/object_row/creation",
    "oov6:null:$defs/object_row/label",
    "oov6:null:$defs/object_row/lifetime_reason",
    "oov7:null:$defs/inferred_family/value",
    "oov7:null:$defs/inferred_size/detail",
    "oov7:null:$defs/metadata_field_class/reason",
    "oov7:null:$defs/metadata_field_class/source",
    "oov7:null:$defs/metadata_field_class/value",
    "oov7:null:$defs/metadata_field_curve/reason",
    "oov7:null:$defs/metadata_field_curve/source",
    "oov7:null:$defs/metadata_field_curve/value",
    "oov7:null:$defs/metadata_field_key_type/reason",
    "oov7:null:$defs/metadata_field_key_type/source",
    "oov7:null:$defs/metadata_field_key_type/value",
    "oov7:null:$defs/metadata_field_modulus_bits/reason",
    "oov7:null:$defs/metadata_field_modulus_bits/source",
    "oov7:null:$defs/metadata_field_modulus_bits/value",
    "oov7:null:$defs/metadata_field_parameter_set/reason",
    "oov7:null:$defs/metadata_field_parameter_set/source",
    "oov7:null:$defs/metadata_field_parameter_set/value",
    "oov7:null:$defs/metadata_field_token/reason",
    "oov7:null:$defs/metadata_field_token/source",
    "oov7:null:$defs/metadata_field_token/value",
    "oov7:null:$defs/metadata_field_value_len/reason",
    "oov7:null:$defs/metadata_field_value_len/source",
    "oov7:null:$defs/metadata_field_value_len/value",
    "oov7:null:$defs/object_row/attribution_reason",
    "oov7:null:$defs/object_row/birth",
    "oov7:null:$defs/object_row/creation",
    "oov7:null:$defs/object_row/label",
    "oov7:null:$defs/object_row/lifetime_reason",
    "oov7:opt:$defs/inferred_family/conflict_completions",
    "oov7:opt:$defs/inferred_family/conflict_value",
    "oov7:opt:$defs/inferred_family/further_conflicts",
    "oov7:opt:$defs/inferred_size/conflict_detail",
    "oov7:opt:$defs/inferred_size/further_conflicts",
    "oov7:opt:$defs/size_detail/about",
    "oov7:opt:$defs/size_detail/curve",
    "oov7:opt:$defs/size_detail/label",
    "oov7:opt:$defs/size_detail/material_octets",
    "oov7:opt:$defs/size_detail/modulus_bytes",
    "oov7:opt:$defs/size_detail/octets",
    "oov7:opt:$defs/size_detail/parameter_set",
    "oov7:opt:$defs/size_detail/size_class",
    "oov8:null:$defs/provider_info/description",
    "oov8:null:$defs/provider_info/manufacturer",
    "oov8:null:$defs/token_row/manufacturer",
    "oov8:null:$defs/token_row/model",
    "oov8:opt:$defs/mechanism_row/instance",
    "oov8:opt:$defs/provider_info/description_reason",
    "oov8:opt:$defs/provider_info/manufacturer_reason",
    "oov8:opt:$defs/token_row/instance",
    "oov8:opt:$defs/token_row/manufacturer_reason",
    "oov8:opt:$defs/token_row/model_reason",
    "oov9:null:$defs/inferred_family/value",
    "oov9:null:$defs/inferred_size/detail",
    "oov9:null:$defs/metadata_field_class/reason",
    "oov9:null:$defs/metadata_field_class/source",
    "oov9:null:$defs/metadata_field_class/value",
    "oov9:null:$defs/metadata_field_curve/reason",
    "oov9:null:$defs/metadata_field_curve/source",
    "oov9:null:$defs/metadata_field_curve/value",
    "oov9:null:$defs/metadata_field_key_type/reason",
    "oov9:null:$defs/metadata_field_key_type/source",
    "oov9:null:$defs/metadata_field_key_type/value",
    "oov9:null:$defs/metadata_field_modulus_bits/reason",
    "oov9:null:$defs/metadata_field_modulus_bits/source",
    "oov9:null:$defs/metadata_field_modulus_bits/value",
    "oov9:null:$defs/metadata_field_parameter_set/reason",
    "oov9:null:$defs/metadata_field_parameter_set/source",
    "oov9:null:$defs/metadata_field_parameter_set/value",
    "oov9:null:$defs/metadata_field_token/reason",
    "oov9:null:$defs/metadata_field_token/source",
    "oov9:null:$defs/metadata_field_token/value",
    "oov9:null:$defs/metadata_field_value_len/reason",
    "oov9:null:$defs/metadata_field_value_len/source",
    "oov9:null:$defs/metadata_field_value_len/value",
    "oov9:null:$defs/object_row/attribution_reason",
    "oov9:null:$defs/object_row/birth",
    "oov9:null:$defs/object_row/creation",
    "oov9:null:$defs/object_row/label",
    "oov9:null:$defs/object_row/lifetime_reason",
    "oov9:opt:$defs/inferred_family/conflict_completions",
    "oov9:opt:$defs/inferred_family/conflict_value",
    "oov9:opt:$defs/inferred_family/further_conflicts",
    "oov9:opt:$defs/inferred_size/conflict_detail",
    "oov9:opt:$defs/inferred_size/further_conflicts",
    "oov9:opt:$defs/size_detail/about",
    "oov9:opt:$defs/size_detail/curve",
    "oov9:opt:$defs/size_detail/label",
    "oov9:opt:$defs/size_detail/material_octets",
    "oov9:opt:$defs/size_detail/modulus_bytes",
    "oov9:opt:$defs/size_detail/octets",
    "oov9:opt:$defs/size_detail/parameter_set",
    "oov9:opt:$defs/size_detail/size_class",
})

class UpgradeArtifactValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validation = load_artifact_validation()

    def setUp(self):
        # Every test rebinds the run inputs: gate runs in other classes
        # rebind the shared module globals, so per-class binding would
        # be order-dependent.
        self.validation.set_inventory_schema_input(
            ROOT / "docs/schema/inventory-v1.schema.json")
        self.validation.set_diff_schema_input(
            ROOT / "docs/schema/inventory-diff-v1.schema.json")

    def test_inventory_validator_accepts_substantive_typed_document(self):
        self.assertEqual(self.validation.inventory_errors(substantive_inventory()), [])

    def test_inventory_validator_accepts_candidate_era_keys(self):
        # c11-era vocabulary in real producer shapes: the new budgets
        # key plus notes[]/notes_suppressed validate against the
        # shipped candidate-era schema (a key in output and in the
        # candidate schema passes).
        document = substantive_inventory()
        document["budgets"].setdefault("native_departed", {}).update({
            "exec_prune_overflow": 0,
            "pair_dropped_base": 0,
            "pair_dropped_rows": 0,
            "pair_prune_overflow": 0,
            "pair_fold_memory_overflow": 0,
        })
        document["notes"] = [{
            "kind": "activation_unsettled",
            "caller": "c0",
            "module": None,
            "pid": 4242,
            "subject": "native owner activation refused",
            "reason": "no settled expected native image",
            "repeats": 1,
        }]
        document["notes_suppressed"] = 0
        self.assertEqual(self.validation.inventory_errors(document), [])

    def test_inventory_validator_accepts_real_pid_and_system_scopes(self):
        # The shipped schema accepts the product's own default output
        # in both scopes. The --pid leg is a real v0.7.1 release
        # capture (native lane, scope_filter is a string). No native
        # --system capture is checked in, so the --system leg reuses
        # those real native bytes with the system-varying fields set
        # per the producer contract: the scope label, scope_filter
        # null (capture.rs resolves System to ScopeFilter::None on any
        # backend, and label() renders None as null via
        # note_native_observation; the prose contract documents null
        # under --system), and the system-only observation.identity
        # block in its exact producer shape (IdentitySummary::json:
        # backend label plus a nullable fallback).
        pid = json.loads(
            (ROOT / "tests/fixtures/upgrade/v071-inventory-native.json").read_text())
        self.assertTrue(pid["scope"].startswith("pid:"))
        self.assertEqual(
            pid["observation"]["attach"]["scope_filter"], "kernel-pid+bpf")
        self.assertEqual(self.validation.inventory_errors(pid), [])
        system = copy.deepcopy(pid)
        system["scope"] = "system"
        system["observation"]["attach"]["scope_filter"] = None
        system["observation"]["identity"] = {
            "backend": "userspace",
            "fallback": None,
        }
        self.assertEqual(self.validation.inventory_errors(system), [])

    def test_inventory_validator_rejects_undeclared_key(self):
        # The real check: a key present in output but absent from the
        # candidate schema stays a hard fail.
        document = substantive_inventory()
        document["not_a_key"] = 1
        errors = self.validation.inventory_errors(document)
        self.assertTrue(
            any("not_a_key" in error for error in errors), errors)

    def test_inventory_errors_refuses_when_unconfigured(self):
        # Fail closed with no run input: unconfigured validation
        # refuses, it never falls back to a snapshot. White-box on
        # the module global (there is deliberately no unsetter).
        module = self.validation
        saved = module._INVENTORY_SCHEMA_INPUT
        self.addCleanup(
            setattr, module, "_INVENTORY_SCHEMA_INPUT", saved)
        module._INVENTORY_SCHEMA_INPUT = None
        self.assertEqual(
            module.inventory_errors(substantive_inventory()),
            ["inventory schema input not configured: pass "
             "--new-inventory-schema"])

    def test_diff_errors_refuses_when_unconfigured(self):
        # Fail closed with no run input: unconfigured diff validation
        # refuses, it never falls back to a snapshot.
        module = self.validation
        saved = module._DIFF_SCHEMA_INPUT
        self.addCleanup(
            setattr, module, "_DIFF_SCHEMA_INPUT", saved)
        module._DIFF_SCHEMA_INPUT = None
        before = substantive_inventory()
        document = valid_diff_document(before, before)
        self.assertEqual(
            module.diff_errors(document, before, before),
            ["diff schema input not configured: pass --new-diff-schema"])

    def test_inventory_validator_rejects_schema_only_document_typed_exactly(self):
        errors = self.validation.inventory_errors({"schema": "p11scope/inventory/v1"})
        self.assertEqual(errors[0], "inventory schema: $: required property 'budgets' is missing")
        self.assertIn("inventory schema: $: required property 'gaps_suppressed' is missing", errors)

    def test_inventory_positive_payload_rejects_hollow_typed_rows(self):
        document = substantive_inventory()
        document["callers"] = []
        errors = self.validation.inventory_errors(document)
        self.assertIn("inventory positive payload: fewer than one typed caller row", errors)
        document = substantive_inventory()
        document["modules"] = []
        errors = self.validation.inventory_errors(document)
        self.assertIn("inventory positive payload: fewer than one typed provider row", errors)
        document = substantive_inventory()
        document["edges"] = []
        errors = self.validation.inventory_errors(document)
        self.assertIn("inventory positive payload: fewer than one typed caller-provider edge", errors)

    def test_artifact_pins_manifest_matches_recorded_hashes(self):
        manifest = json.loads(
            (ROOT / "scripts/upgrade-artifact-pins.json").read_text()
        )
        self.assertEqual(
            set(manifest["artifacts"]),
            {"v071-deb", "v071-rpm", "v071-observer-binary", "v071-profile-fixture"},
        )
        self.assertEqual(
            manifest["artifacts"]["v071-deb"]["sha256"],
            "f7bf841286c7308fe9b998f04a5158ea2b95c2a5912171d51487208fc5ce74a6",
        )
        self.assertEqual(
            manifest["artifacts"]["v071-rpm"]["sha256"],
            "fac6918c0bb01100d295e71a8cac0c65a6d28b12a1d8041bf8b25b7636ef8fd3",
        )
        self.assertEqual(
            manifest["artifacts"]["v071-observer-binary"]["sha256"],
            "36a0f57e4ad4d425bdf5cfb4ef5277937beeda3f5f87bf180545d5e7068fa17e",
        )
        self.assertEqual(
            manifest["artifacts"]["v071-profile-fixture"]["sha256"],
            "50d3c8276231131cffb339508007d943663e112d48c48e974b0944adc0db6766",
        )

    def test_cbom_exact_format_and_version_refusals(self):
        source = substantive_inventory()
        document = UpgradeGate6Harness.cbom(inventory_cbom_properties(source))
        bad_format = copy.deepcopy(document)
        bad_format["bomFormat"] = "SPDX"
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_format, source),
            ["refused: cbom bomFormat 'SPDX' is not 'CycloneDX'"],
        )
        bad_version = copy.deepcopy(document)
        bad_version["specVersion"] = "1.5"
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_version, source),
            ["refused: cbom specVersion '1.5' is not '1.6'"],
        )

    def test_diff_positive_payload_rejects_hollow_caller_projections(self):
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        for side in ("before", "after"):
            hollow = copy.deepcopy(document)
            hollow[side]["evidence"]["caller_occurrences"] = []
            errors = self.validation.diff_errors(hollow, before, after)
            self.assertIn(f"diff positive payload: fewer than one caller occurrence on {side}", errors)

    def test_inventory_validator_rejects_each_required_root_field(self):
        schema = json.loads((ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        required = schema["required"]
        self.assertEqual(len(required), 17)
        for key in required:
            with self.subTest(key=key):
                document = substantive_inventory()
                del document[key]
                self.assertIn(
                    f"inventory schema: $: required property '{key}' is missing",
                    self.validation.inventory_errors(document),
                )

    def test_cbom_inventory_validator_requires_source_flow_through(self):
        source = substantive_inventory()
        cbom = UpgradeGate6Harness.cbom(inventory_cbom_properties(source))
        self.assertEqual(self.validation.cbom_inventory_errors(cbom, source), [])
        hollow = copy.deepcopy(cbom)
        hollow["components"] = []
        hollow["dependencies"] = []
        hollow_errors = self.validation.cbom_inventory_errors(hollow, source)
        self.assertIn("cbom positive payload: fewer than one typed applications component", hollow_errors)
        self.assertIn("cbom positive payload: fewer than one typed providers component", hollow_errors)
        self.assertIn("cbom positive payload: fewer than one typed algorithms component", hollow_errors)
        present = {"applications": 1, "providers": 1, "algorithms": 1, "keys": 0}
        for name, count in present.items():
            with self.subTest(name=name):
                mismatched = copy.deepcopy(cbom)
                for prop in mismatched["metadata"]["properties"]:
                    if prop["name"] == f"p11scope:{name}":
                        prop["value"] = "2"
                mismatch_errors = self.validation.cbom_inventory_errors(mismatched, source)
                self.assertIn(
                    f"cbom positive payload: 'p11scope:{name}' is 2, "
                    f"but {count} typed component(s) are present",
                    mismatch_errors,
                )
        non_decimal = copy.deepcopy(cbom)
        for prop in non_decimal["metadata"]["properties"]:
            if prop["name"] == "p11scope:established_source_query":
                prop["value"] = "x"
        self.assertIn(
            "cbom property 'p11scope:established_source_query' is 'x', expected a decimal count",
            self.validation.cbom_inventory_errors(non_decimal, source),
        )
        sparse = {"bomFormat": "CycloneDX", "metadata": {"properties": []}}
        self.assertEqual(
            self.validation.cbom_inventory_errors(sparse, source)[0],
            "refused: cbom specVersion None is not '1.6'",
        )

    def test_cbom_inventory_validator_rejects_schema_violations(self):
        source = substantive_inventory()
        cbom = UpgradeGate6Harness.cbom(inventory_cbom_properties(source))
        bad_name = copy.deepcopy(cbom)
        bad_name["components"][0]["name"] = 123
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_name, source),
            ["cbom schema: $.components[0].name: is integer, expected string"],
        )
        bad_dependency = copy.deepcopy(cbom)
        bad_dependency["dependencies"][0] = {"ref": 123}
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_dependency, source),
            ["cbom schema: $.dependencies[0].ref: is integer, expected string"],
        )

    def test_diff_validator_accepts_candidate_snapshot_key(self):
        # c11-era diff vocabulary in the real producer shape: the
        # before/after snapshots carry gap_links_dropped (0 in live
        # output; always emitted by the candidate renderer).
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        document["before"]["gap_links_dropped"] = 0
        document["after"]["gap_links_dropped"] = 1
        self.assertEqual(self.validation.diff_errors(document, before, after), [])

    def test_diff_validator_accepts_null_edge_coverage(self):
        # The diff renderer emits null when the parsed edge lacks
        # coverage: the reader maps a missing coverage key to None
        # (input.rs optional_object; an explicit JSON null input is
        # refused) and the report struct serializes the Option with no
        # skip, so the field renders as null on either side; the prose
        # contract calls the edge coverage nullable. This test pins
        # the output shape on both duplicated schema halves through
        # the double, using schema-valid null-carrying inputs as
        # scaffolding (both projections asserted null).
        before = substantive_inventory()
        after = substantive_inventory()
        before["edges"][0]["entries"]["coverage"] = None
        after["edges"][0]["entries"]["coverage"] = None
        document = valid_diff_document(before, after)
        self.assertIsNone(
            document["before"]["evidence"]["edges"][0]["coverage"])
        self.assertIsNone(
            document["after"]["evidence"]["edges"][0]["coverage"])
        self.assertEqual(self.validation.diff_errors(document, before, after), [])

    def test_nullable_and_optional_schema_sites_kill_reversion(self):
        # Class-closure sweep for the nullable/omitted-output class in
        # the two top-level schemas (inventory-v1 and
        # inventory-diff-v1). Every site the walker finds there is
        # reverted in memory (null clauses dropped, or the key
        # required), and a document carrying null (or the omission) at
        # that site must fail with a site-attributed error, while a
        # non-null-at-site twin still passes the reverted schema (a
        # surgical revert, not corruption). Each row names its host
        # document; a row no host can carry fails loudly instead of
        # passing vacuously. The versioned object-observations schemas
        # have their own sweep below.
        json_schema = self.validation.json_schema
        schema_files = {
            "inv": ROOT / "docs/schema/inventory-v1.schema.json",
            "diff": ROOT / "docs/schema/inventory-diff-v1.schema.json",
        }
        schemas = {
            short: json.loads(path.read_text()) for short, path in schema_files.items()
        }
        walked = {
            short: _walk_nullable_sites(schema)
            for short, schema in schemas.items()
        }
        found = {
            f"{short}:{row['kind']}:/{_site_id(row)}"
            for short, rows in walked.items() for row in rows
        }
        missing = _EXPECTED_SWEEP_SITES - found
        extra = found - _EXPECTED_SWEEP_SITES
        if missing or extra:
            self.fail(
                "sweep site drift: "
                f"missing={sorted(missing)} extra={sorted(extra)}")

        def attempt(short, schema, schema_file, row, base, full_errors):
            parent, leaf = row["doc"][:-1], row["doc"][-1][0]
            document = copy.deepcopy(base)
            if not _ensure_ancestors(document, schema, parent):
                return "ancestor graft conflict"
            holders = _holders(document, parent)
            if not holders or not all(
                    isinstance(holder, dict) for holder in holders):
                return "site holder is not an object"
            if row["kind"] == "null":
                holders[0][leaf] = None
            else:
                holders[0].pop(leaf, None)
            accepted = full_errors(document)
            if accepted:
                return f"mutant rejected by current schema: {accepted[0]}"
            reverted = copy.deepcopy(schema)
            _revert_site(reverted, row)
            killed = json_schema.validate(
                document, reverted, schema_file, strict=True)
            leaf_path = "$" + "".join(
                "[0]" if step == ("items",) else f".{step[0]}"
                for step in row["doc"])
            attributed = killed and (leaf in str(killed) or any(
                error.endswith("matches no anyOf clause")
                and leaf_path.startswith(error.split(":")[0])
                for error in killed))
            if not attributed:
                return f"revert not killed: {killed}"
            twin = copy.deepcopy(document)
            node = _schema_node(schema, row["schema"])
            for holder in _holders(twin, parent):
                if row["kind"] == "null":
                    holder[leaf] = _minimal_value(node, allow_null=False)
                else:
                    parent_node = _schema_node(schema, row["schema"][:-1])
                    holder[leaf] = _minimal_value(
                        parent_node["properties"][leaf])
            twin_errors = json_schema.validate(
                twin, reverted, schema_file, strict=True)
            if twin_errors:
                return f"revert not surgical: {twin_errors[0]}"
            return None

        for short, rows in walked.items():
            schema, schema_file = schemas[short], schema_files[short]
            for row in rows:
                site = f"{short}:{row['kind']}:/{_site_id(row)}"
                with self.subTest(site=site):
                    if short == "inv":
                        candidates = [
                            (_sweep_inventory_base(name),
                             self.validation.inventory_errors)
                            for name in _inventory_sweep_bases(row)
                        ]
                    else:
                        before_source = substantive_inventory()
                        after_source = substantive_inventory()
                        candidates = [(
                            valid_diff_document(before_source, after_source),
                            lambda document: self.validation.diff_errors(
                                document, before_source, after_source),
                        )]
                    failures = []
                    for base, full_errors in candidates:
                        failure = attempt(
                            short, schema, schema_file, row, base, full_errors)
                        if failure is None:
                            break
                        failures.append(failure)
                    else:
                        self.fail(
                            f"no host document for {site}: "
                            + "; ".join(failures))

    def test_versioned_object_observation_sites_kill_reversion(self):
        # Class-closure sweep for the versioned object-observations
        # schemas (the v1 base file plus v2-v9) behind the artifact
        # validator's version dispatch, and the v8 provider section
        # file. Same mechanics as the top-level sweep: every walked
        # site reverts in memory and a section carrying null (or the
        # omission) at that site must fail with a site-attributed
        # error. Every use path is considered for the kill; one valid
        # witness kills the shared guard, and instantiated holders
        # are twin-scrubbed non-null to prove a surgical revert. Rows
        # are schema nodes, so a shared $defs guard is tested once no
        # matter how many properties reference it; unreferenced $defs
        # entries are swept as documented contract roots of their own.
        # The pinned set below names every row.
        json_schema = self.validation.json_schema
        schemas, schema_files = {}, {}
        for version, filename in _OBJECT_OBSERVATIONS_SCHEMA_FILES.items():
            path = ROOT / "docs/schema" / filename
            schemas[version] = json.loads(path.read_text())
            schema_files[version] = path
        walked = {}
        for version, schema in schemas.items():
            rows = _walk_nullable_sites(schema, schema)
            for defname, node in _unreferenced_defs(schema).items():
                for row in _walk_nullable_sites(
                        node, schema, (),
                        (("$defs", defname),)):
                    row["defroot"] = defname
                    rows.append(row)
            walked[version] = sorted(
                _dedup_oo_rows(rows),
                key=lambda row: (_schema_site_id(row["schema"]),
                                 row["kind"]))
        found = {
            f"oov{version}:{row['kind']}:"
            f"{_schema_site_id(row['schema'])}"
            for version, rows in walked.items() for row in rows
        }
        missing = _EXPECTED_OO_SWEEP_SITES - found
        extra = found - _EXPECTED_OO_SWEEP_SITES
        if missing or extra:
            self.fail(
                "versioned sweep site drift: "
                f"missing={sorted(missing)} extra={sorted(extra)}")
        hosts = {}
        for version, schema in schemas.items():
            host = _sweep_oo_host(version, schema)
            if version == 8:
                errors = json_schema.validate(
                    host, schema, schema_files[version], strict=True)
            else:
                errors = self.validation.object_observations_schema_errors(
                    host)
            self.assertEqual(errors, [], f"v{version} host section invalid")
            hosts[version] = host

        def attempt(version, schema, schema_file, host, full_errors,
                    scope, row, doc_path):
            parent, leaf = doc_path[:-1], doc_path[-1][0]
            section = copy.deepcopy(host)
            if not _ensure_ancestors(section, schema, parent,
                                     base=scope(schema)):
                return "ancestor graft conflict"
            holders = _holders(section, parent)
            if not holders or not all(
                    isinstance(holder, dict) for holder in holders):
                return "site holder is not an object"
            if row["kind"] == "null":
                holders[0][leaf] = None
            else:
                holders[0].pop(leaf, None)
            parent_node = _schema_node(schema, row["schema"][:-1])
            if (row["kind"] == "opt" and isinstance(parent_node, dict)
                    and "allOf" in parent_node):
                arms = [arm for arm in _oo_allof_arms(parent_node)
                        if leaf not in arm.get("required", [])]
                if not arms:
                    return "no union arm omits the leaf"
                holders[0].clear()
                for key in arms[0].get("required", []):
                    holders[0][key] = _minimal_value(
                        arms[0]["properties"].get(key, {}), schema,
                        allow_null=False)
                holders[0].pop(leaf, None)
            accepted = full_errors(section)
            if accepted:
                return f"mutant rejected by current schema: {accepted[0]}"
            reverted = copy.deepcopy(schema)
            _revert_site(reverted, row)
            killed = json_schema.validate(
                section, scope(reverted), schema_file, strict=True)
            leaf_path = "$" + "".join(
                "[0]" if step == ("items",) else f".{step[0]}"
                for step in doc_path)
            attributed = killed and (leaf in str(killed) or any(
                error.endswith("matches no anyOf clause")
                and leaf_path.startswith(error.split(":")[0])
                for error in killed))
            if not attributed:
                return f"revert not killed: {killed}"
            twin = copy.deepcopy(section)
            twin_arm = None
            if isinstance(parent_node, dict) and "allOf" in parent_node:
                for arm in _oo_allof_arms(parent_node):
                    if leaf in arm.get("properties", {}):
                        twin_arm = arm
                        break
                if twin_arm is None:
                    return "leaf mentioned by no union arm"
            for twin_path in row["docs"]:
                twin_holders = _holders(twin, twin_path[:-1]) or []
                for holder in twin_holders:
                    if not isinstance(holder, dict):
                        continue
                    if twin_arm is not None:
                        holder.clear()
                        for key in twin_arm.get("required", []):
                            holder[key] = _minimal_value(
                                twin_arm["properties"].get(key, {}), schema,
                                allow_null=False)
                        holder[leaf] = _minimal_value(
                            twin_arm["properties"][leaf], schema,
                            allow_null=row["kind"] != "null")
                    elif row["kind"] == "null":
                        node = _schema_node(schema, row["schema"])
                        holder[leaf] = _minimal_value(
                            node, schema, allow_null=False)
                    else:
                        holder[leaf] = _minimal_value(
                            parent_node["properties"][leaf], schema)
            twin_errors = json_schema.validate(
                twin, scope(reverted), schema_file, strict=True)
            if twin_errors:
                return f"revert not surgical: {twin_errors[0]}"
            return None

        def_hosts = {}
        for version, rows in walked.items():
            for row in rows:
                defroot = row.get("defroot")
                if defroot is not None and (version, defroot) not in def_hosts:
                    objects = _sweep_oo_def_host(version, defroot)
                    self.assertTrue(
                        objects, f"v{version} ${defroot} host empty")
                    node = schemas[version]["$defs"][defroot]
                    for host in objects:
                        errors = json_schema.validate(
                            host, node, schema_files[version], strict=True)
                        self.assertEqual(
                            errors, [],
                            f"v{version} ${defroot} host invalid")
                    def_hosts[(version, defroot)] = objects

        for version, rows in walked.items():
            schema = schemas[version]
            schema_file = schema_files[version]
            if version == 8:
                section_errors = lambda section: json_schema.validate(
                    section, schema, schema_file, strict=True)
            else:
                section_errors = (
                    self.validation.object_observations_schema_errors)
            for row in rows:
                site = (f"oov{version}:{row['kind']}:"
                        f"{_schema_site_id(row['schema'])}")
                with self.subTest(site=site):
                    defroot = row.get("defroot")
                    if defroot is None:
                        def scope(node_schema):
                            return node_schema

                        pairs = [(hosts[version], doc_path)
                                 for doc_path in row["docs"]]
                        full_errors = section_errors
                    else:
                        node = schema["$defs"][defroot]

                        def scope(node_schema, _name=defroot):
                            return node_schema["$defs"][_name]

                        def full_errors(section, _node=node):
                            return json_schema.validate(
                                section, _node, schema_file, strict=True)

                        pairs = [
                            (host, doc_path)
                            for host in def_hosts[(version, defroot)]
                            for doc_path in row["docs"]
                        ]
                    failures = []
                    for host, doc_path in pairs:
                        failure = attempt(
                            version, schema, schema_file, host,
                            full_errors, scope, row, doc_path)
                        if failure is None:
                            break
                        failures.append(
                            f"{_site_id({'doc': doc_path})}: {failure}")
                    else:
                        self.fail(
                            f"no host path for {site}: "
                            + "; ".join(failures))

    def test_schema_sweep_covers_every_schema_file(self):
        # No-miss guard for the nullable/optional class: every schema
        # file under docs/schema is either swept (each nullable or
        # optional node found by an independent full-tree scan,
        # $defs entries included, has a committed site row) or
        # explicitly scoped out with a reason. A new file, an
        # unscanned $defs entry, or a site without a row fails here.
        files = sorted(
            path.name for path in (ROOT / "docs/schema").glob("*.schema.json"))
        self.assertEqual(set(files), set(_SCHEMA_SWEEP_SCOPE))
        committed = _EXPECTED_SWEEP_SITES | _EXPECTED_OO_SWEEP_SITES
        for filename in files:
            status, detail = _SCHEMA_SWEEP_SCOPE[filename]
            if status != "sweep":
                continue
            schema = json.loads(
                (ROOT / "docs/schema" / filename).read_text())
            keep_combinators = detail != "inv" and detail != "diff"
            scanned, defs_seen = _scan_file_sites(schema, keep_combinators)
            self.assertEqual(
                defs_seen, set(schema.get("$defs", {})),
                f"{filename}: unscanned $defs entry")
            if keep_combinators:
                found = {f"{detail}:{kind}:{path}" for kind, path in scanned}
            else:
                found = {f"{detail}:{kind}:/{path}" for kind, path in scanned}
            expected = {row for row in committed
                        if row.startswith(f"{detail}:")}
            self.assertEqual(
                found, expected, f"{filename}: site drift")

    def test_diff_limitations_enum_matches_documented_vocabulary(self):
        # The delivered diff schema enumerates every limitation code
        # the renderer can emit (8 always + 3 input-dependent + 2
        # sided pre_fold, per the versioned doc); the lifecycle gate
        # pins its accepted names from this enum.
        schema = json.loads(
            (ROOT / "docs/schema/inventory-diff-v1.schema.json").read_text())
        enum = schema["properties"]["limitations"]["items"]["enum"]
        self.assertEqual(
            set(enum),
            {
                "absence_is_not_removal",
                "application_groups_use_recorded_paths",
                "counts_are_independent_windows",
                "host_boot_continuity_unknown",
                "physical_continuity_unknown",
                "process_continuity_unknown",
                "scope_completeness_unknown",
                "semantic_details_not_compared",
                "unknown_clock_basis",
                "unknown_clock_unit",
                "unknown_start_time_unit",
                "pre_fold_before",
                "pre_fold_after",
            })

    def test_diff_validator_requires_ten_field_typed_document_and_consistency(self):
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        self.assertEqual(self.validation.diff_errors(document, before, after), [])
        schema = json.loads((ROOT / "docs/schema/inventory-diff-v1.schema.json").read_text())
        required = schema["required"]
        self.assertEqual(len(required), 10)
        for key in required:
            with self.subTest(key=key):
                sparse = copy.deepcopy(document)
                del sparse[key]
                self.assertIn(
                    f"diff schema: $: required property '{key}' is missing",
                    self.validation.diff_errors(sparse, before, after),
                )
        mistyped = copy.deepcopy(document)
        mistyped["summary"]["module_paths_changed"] = "1"
        self.assertEqual(
            self.validation.diff_errors(mistyped, before, after),
            ["diff schema: $.summary.module_paths_changed: is string, expected integer"],
        )
        inconsistent = copy.deepcopy(document)
        inconsistent["before"]["scope"] = "other"
        self.assertIn(
            "diff before.scope is 'other', expected 'system'",
            self.validation.diff_errors(inconsistent, before, after),
        )

    def test_inventory_validator_rejects_wrong_nested_types(self):
        document = substantive_inventory()
        document["observation"]["passes"] = "2"
        self.assertIn(
            "inventory schema: $.observation.passes: is string, expected integer",
            self.validation.inventory_errors(document),
        )

        document = substantive_inventory()
        document["modules"][0]["paths"] = None
        self.assertIn(
            "inventory schema: $.modules[0].paths: is null, expected array",
            self.validation.inventory_errors(document),
        )

        document = substantive_inventory()
        document["gaps_suppressed"] = True
        self.assertIn(
            "inventory schema: $.gaps_suppressed: is boolean, expected integer",
            self.validation.inventory_errors(document),
        )

    def test_diff_validator_rejects_snapshot_inconsistent_with_source(self):
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        document["before"]["observation"]["started_ns"] += 1
        self.assertIn(
            "diff before.observation.started_ns is 101, expected 100",
            self.validation.diff_errors(document, before, after),
        )

    def test_inventory_strict_mode_refuses_extra_wrongid_missing(self):
        document = substantive_inventory()
        extra = copy.deepcopy(document)
        extra["zzz_extra"] = 1
        self.assertIn(
            "inventory schema: $: additional property 'zzz_extra' is not allowed",
            self.validation.inventory_errors(extra),
        )
        nested = copy.deepcopy(document)
        nested["callers"][0]["zzz_extra"] = 1
        self.assertIn(
            "inventory schema: $.callers[0]: additional property 'zzz_extra' is not allowed",
            self.validation.inventory_errors(nested),
        )
        wrong_id = copy.deepcopy(document)
        wrong_id["schema"] = "wrong/schema"
        self.assertIn(
            "inventory schema: $.schema: value 'wrong/schema' is not const 'p11scope/inventory/v1'",
            self.validation.inventory_errors(wrong_id),
        )
        missing = copy.deepcopy(document)
        del missing["callers"][0]["pid"]
        self.assertIn(
            "inventory schema: $.callers[0]: required property 'pid' is missing",
            self.validation.inventory_errors(missing),
        )

    def test_object_observations_dispatch_refuses_unknown_version(self):
        self.assertIn(
            "refused: inventory object_observations version 99 has no shipped product schema",
            self.validation.object_observations_schema_errors({"version": 99}),
        )
        self.assertIn(
            "refused: inventory object_observations version 'x' has no shipped product schema",
            self.validation.object_observations_schema_errors({"version": "x"}),
        )

    def test_inventory_accepts_producer_grounded_nulls_and_conditionals(self):
        document = substantive_inventory()
        caller = document["callers"][0]
        caller["launched_by_gap"] = None
        caller["launched_by_unit"] = "user@1000.service"
        caller["launched_by"][0]["exe_gap"] = "exe unreadable"
        caller["launched_by"][0]["folded"] = 2
        caller["metadata"] = {
            "status": "pending", "reason": None, "revision": "0",
            "sample_started_ns": None, "sample_ended_ns": None, "validity": None,
            "cgroup": {"status": "unknown", "source": None, "directory_inode": None,
                       "mount_context": None, "reason": None},
            "container": {"status": "unknown", "source": None, "runtime": None,
                          "id": None, "reason": None},
            "pod": {"status": "unknown", "source": None, "uid": None, "reason": None},
        }
        module = document["modules"][0]
        module["provider_info"] = {
            "cryptoki_major": 2, "cryptoki_minor": 40,
            "manufacturer": "SoftHSM", "description": None,
            "flags": 0, "library_major": 2, "library_minor": 6,
        }
        module["initialize"]["last_error_rv"] = {"rv": 7, "rv_hex": "0x7", "name": None}
        document["edges"][0]["mechanisms"] = [{
            "mechanism": 1, "mechanism_hex": "0x1", "name": None,
            "operations": ["sign"], "calls": 2, "errors": 0, "last_seen_ns": 9,
            "evidence": {"functions": ["C_Sign"],
                         "returns": [{"rv": 0, "rv_hex": "0x0", "name": None}],
                         "truncated": False},
        }]
        document["edges"][0]["operations"] = {
            "calls": 2, "started": 2, "completed": 2, "cancelled": 0,
            "failed": 0, "unknown": 0, "orphans": 0, "dropped": 0,
            "last_seen_ns": 9, "active": [],
            "evidence": {"state_reconciliations": 0, "session_cancel_ambiguities": 0,
                         "session_cancel_unknown_flags": 0, "operation_state_imports": 0,
                         "auth_state_ambiguities": 0, "semantic_capture_failures": 0,
                         "async_duplicates": 0, "async_evictions": 0,
                         "unmatched_closes": 0},
        }
        document["provider_observations"] = {"version": 8, "tokens": [],
                                             "mechanisms": [], "gaps": []}
        document["excluded_modules"] = []
        document["unmatched_modules"] = []
        document["prearm"] = [{
            "path": "/x.so",
            "identity": {"device": {"major": 0, "minor": 0}, "inode": 1, "sha256": None},
            "mapped": False, "attached_at_ns": None,
            "watch": {"since_ns": None, "state": "armed"},
            "unobserved_windows": [{"start_ns": 0, "end_ns": 1, "reason": "late_discovery"}],
        }]
        self.assertEqual(self.validation.inventory_errors(document), [])

    def test_inventory_strict_mode_rejects_mistyped_nested_contract_fields(self):
        document = substantive_inventory()
        document["callers"][0]["image"]["exe"]["path"] = 42
        self.assertTrue(self.validation.inventory_errors(document))
        document = substantive_inventory()
        document["edges"][0]["entries"]["coverage"] = "x"
        self.assertTrue(self.validation.inventory_errors(document))
        document = substantive_inventory()
        document["object_observations"]["objects"] = ["x"]
        errors = self.validation.inventory_errors(document)
        self.assertTrue(errors)
        self.assertTrue(
            any("object_observations" in error for error in errors), errors
        )

    def test_diff_strict_mode_refuses_extra_wrongid_missing(self):
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        extra = copy.deepcopy(document)
        extra["zzz_extra"] = 1
        self.assertIn(
            "diff schema: $: additional property 'zzz_extra' is not allowed",
            self.validation.diff_errors(extra, before, after),
        )
        nested = copy.deepcopy(document)
        nested["before"]["scope_completeness"] = "zzz"
        self.assertTrue(self.validation.diff_errors(nested, before, after))
        wrong_id = copy.deepcopy(document)
        wrong_id["schema"] = "wrong/schema"
        self.assertIn(
            "diff schema: $.schema: value 'wrong/schema' is not const 'p11scope/inventory-diff/v1'",
            self.validation.diff_errors(wrong_id, before, after),
        )
        missing = copy.deepcopy(document)
        del missing["comparison"]
        self.assertIn(
            "diff schema: $: required property 'comparison' is missing",
            self.validation.diff_errors(missing, before, after),
        )

    def test_diff_references_must_resolve_inside_pools(self):
        before = substantive_inventory()
        after = substantive_inventory()
        after["scope"] = "cgroup:/other"
        oob_app = copy.deepcopy(valid_diff_document(before, after))
        oob_app["application_changes"][0]["before"] = [99]
        self.assertIn(
            "diff application_changes[0].before reference 99 does not resolve within the before edges pool",
            self.validation.diff_errors(oob_app, before, after),
        )
        oob_module = copy.deepcopy(valid_diff_document(before, after))
        oob_module["module_contents"][0]["after"] = [7]
        self.assertIn(
            "diff module_contents[0].after reference 7 does not resolve within the after modules pool",
            self.validation.diff_errors(oob_module, before, after),
        )
        oob_pop = copy.deepcopy(valid_diff_document(before, after))
        oob_pop["application_changes"][0]["before_population"]["callers"] = [5]
        self.assertIn(
            "diff application_changes[0].before_population.callers reference 5 "
            "does not resolve within the before callers pool",
            self.validation.diff_errors(oob_pop, before, after),
        )
        oob_path = copy.deepcopy(valid_diff_document(before, after))
        oob_path["application_changes"][0]["key"]["exe_path_ref"] = 3
        self.assertIn(
            "diff application_changes[0].key.exe_path_ref 3 "
            "does not resolve to a compared application path",
            self.validation.diff_errors(oob_path, before, after),
        )

    def test_diff_ordering_must_hold(self):
        before = substantive_inventory()
        second = copy.deepcopy(before["callers"][0])
        second["id"] = "c1"
        second["pid"] = 4243
        before["callers"].append(second)
        after = substantive_inventory()
        unsorted_occ = copy.deepcopy(valid_diff_document(before, after))
        unsorted_occ["before"]["evidence"]["caller_occurrences"] = [1, 0]
        self.assertIn(
            "diff before.evidence.caller_occurrences is not sorted",
            self.validation.diff_errors(unsorted_occ, before, after),
        )
        unsorted_refs = copy.deepcopy(valid_diff_document(before, after))
        unsorted_refs["module_contents"][0]["after"] = [1, 0]
        self.assertIn(
            "diff module_contents[0].after references are not sorted",
            self.validation.diff_errors(unsorted_refs, before, after),
        )
        unsorted_paths = copy.deepcopy(valid_diff_document(before, after))
        unsorted_paths["comparison"]["application_paths"] = ["/b", "/a"]
        self.assertIn(
            "diff comparison.application_paths is not sorted",
            self.validation.diff_errors(unsorted_paths, before, after),
        )
        dup_paths = copy.deepcopy(valid_diff_document(before, after))
        dup_paths["comparison"]["application_paths"] = ["/a", "/a"]
        self.assertIn(
            "diff schema: $.comparison.application_paths: item 1 duplicates an earlier item",
            self.validation.diff_errors(dup_paths, before, after),
        )
        unsorted_changes = copy.deepcopy(valid_diff_document(before, after))
        unsorted_changes["application_changes"][0]["changes"] = ["entries", "caller_population"]
        self.assertIn(
            "diff application_changes[0].changes are not sorted",
            self.validation.diff_errors(unsorted_changes, before, after),
        )
        dup_changes = copy.deepcopy(valid_diff_document(before, after))
        dup_changes["application_changes"][0]["changes"] = ["entries", "entries"]
        self.assertIn(
            "diff schema: $.application_changes[0].changes: item 1 duplicates an earlier item",
            self.validation.diff_errors(dup_changes, before, after),
        )

    def test_diff_occurrence_cardinality_matches_sources(self):
        before = substantive_inventory()
        after = substantive_inventory()
        document = valid_diff_document(before, after)
        document["before"]["evidence"]["caller_occurrences"] = [0, 0]
        self.assertIn(
            "diff before.evidence.caller_occurrences has 2 references for 1 source callers",
            self.validation.diff_errors(document, before, after),
        )

    def test_diff_compared_group_positive_rule(self):
        before = substantive_inventory()
        after = substantive_inventory()
        unresolved_only = copy.deepcopy(valid_diff_document(before, after))
        unresolved_only["summary"]["application_groups_compared"] = 0
        unresolved_only["application_changes"] = []
        unresolved_only["module_contents"] = []
        unresolved_only["unresolved"] = [
            {"side": "before", "kind": "caller", "reasons": ["comparison skipped"]}
        ]
        self.assertIn(
            "diff positive payload: fewer than one compared application group",
            self.validation.diff_errors(unresolved_only, before, after),
        )
        lying = copy.deepcopy(valid_diff_document(before, after))
        lying["application_changes"] = []
        lying["module_contents"] = []
        self.assertIn(
            "diff positive payload: no compared group backed by rows on both sides",
            self.validation.diff_errors(lying, before, after),
        )

    def test_cbom_exact_format_and_version(self):
        source = substantive_inventory()
        cbom = UpgradeGate6Harness.cbom(inventory_cbom_properties(source))
        bad_format = copy.deepcopy(cbom)
        bad_format["bomFormat"] = "SPDX"
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_format, source),
            ["refused: cbom bomFormat 'SPDX' is not 'CycloneDX'"],
        )
        bad_version = copy.deepcopy(cbom)
        bad_version["specVersion"] = "1.5"
        self.assertEqual(
            self.validation.cbom_inventory_errors(bad_version, source),
            ["refused: cbom specVersion '1.5' is not '1.6'"],
        )
        nested_extra = copy.deepcopy(cbom)
        nested_extra["components"][0]["zzz_extra"] = 1
        self.assertIn(
            "cbom schema: $.components[0]: additional property 'zzz_extra' is not allowed",
            self.validation.cbom_inventory_errors(nested_extra, source),
        )
        missing_ref = copy.deepcopy(cbom)
        missing_ref["dependencies"] = [{"dependsOn": []}]
        self.assertTrue(self.validation.cbom_inventory_errors(missing_ref, source))


class UpgradeJsonSchemaConformanceTests(unittest.TestCase):
    """Compact conformance matrix for the stdlib schema evaluator.

    Covers every keyword the shipped schemas use (plus strict mode and the
    draft-07 $ref-sibling rule). Each row is (name, schema, instance,
    strict, expect_pass).
    """

    CASES = [
        ("type-string-pass", {"type": "string"}, "x", False, True),
        ("type-string-fail", {"type": "string"}, 1, False, False),
        ("type-integer-pass", {"type": "integer"}, 3, False, True),
        ("type-integer-bool-fail", {"type": "integer"}, True, False, False),
        ("type-boolean-bool-pass", {"type": "boolean"}, False, False, True),
        ("type-boolean-int-fail", {"type": "boolean"}, 1, False, False),
        ("type-null-pass", {"type": "null"}, None, False, True),
        ("type-null-fail", {"type": "null"}, 0, False, False),
        ("type-object-pass", {"type": "object"}, {"a": 1}, False, True),
        ("type-array-pass", {"type": "array"}, [1], False, True),
        ("required-pass", {"required": ["a"]}, {"a": 1, "b": 2}, False, True),
        ("required-fail", {"required": ["a"]}, {"b": 2}, False, False),
        ("properties-pass", {"properties": {"a": {"type": "integer"}}}, {"a": 1}, False, True),
        ("properties-fail", {"properties": {"a": {"type": "integer"}}}, {"a": "x"}, False, False),
        ("pattern-pass", {"patternProperties": {"^x-": {"type": "integer"}}}, {"x-a": 1}, False, True),
        ("pattern-fail", {"patternProperties": {"^x-": {"type": "integer"}}}, {"x-a": "s"}, False, False),
        ("pattern-nomatch", {"patternProperties": {"^x-": {"type": "integer"}}}, {"y": "s"}, False, True),
        ("additional-true", {"properties": {"a": {}}, "additionalProperties": True}, {"a": 1, "b": 2}, False, True),
        ("additional-false", {"properties": {"a": {}}, "additionalProperties": False}, {"a": 1, "b": 2}, False, False),
        ("additional-dict", {"properties": {"a": {}}, "additionalProperties": {"type": "integer"}}, {"a": 1, "b": "x"}, False, False),
        ("pattern-str-pass", {"pattern": "^[a-f0-9]+$"}, "ab12", False, True),
        ("pattern-str-fail", {"pattern": "^[a-f0-9]+$"}, "zz", False, False),
        ("pattern-null-pass", {"type": ["null", "string"], "pattern": "^a+$"}, None, False, True),
        ("minimum-null-pass", {"type": ["integer", "null"], "minimum": 0}, None, False, True),
        ("const-pass", {"const": "v1"}, "v1", False, True),
        ("const-fail", {"const": "v1"}, "v2", False, False),
        ("const-type-strict", {"const": 1}, True, False, False),
        ("enum-pass", {"enum": ["a", "b"]}, "b", False, True),
        ("enum-fail", {"enum": ["a", "b"]}, "c", False, False),
        ("minimum-pass", {"minimum": 2}, 2, False, True),
        ("minimum-fail", {"minimum": 2}, 1, False, False),
        ("maximum-fail", {"maximum": 2}, 3, False, False),
        ("minLength-fail", {"minLength": 2}, "x", False, False),
        ("maxLength-fail", {"maxLength": 2}, "xyz", False, False),
        ("items-pass", {"items": {"type": "integer"}}, [1, 2], False, True),
        ("items-fail", {"items": {"type": "integer"}}, [1, "x"], False, False),
        ("prefixItems-pass", {"prefixItems": [{"type": "integer"}]}, [1, "x"], False, True),
        ("prefixItems-fail", {"prefixItems": [{"type": "integer"}]}, ["x"], False, False),
        ("additionalItems-fail", {"prefixItems": [{"type": "integer"}], "additionalItems": {"type": "integer"}}, [1, "x"], False, False),
        ("dependentRequired-pass", {"dependentRequired": {"a": ["b"]}}, {"a": 1, "b": 2}, False, True),
        ("dependentRequired-fail", {"dependentRequired": {"a": ["b"]}}, {"a": 1}, False, False),
        ("contains-pass", {"contains": {"type": "integer"}}, ["x", 1], False, True),
        ("contains-fail", {"contains": {"type": "integer"}}, ["x"], False, False),
        ("exclusiveMinimum-fail", {"exclusiveMinimum": 2}, 2, False, False),
        ("multipleOf-fail", {"multipleOf": 2}, 3, False, False),
        ("uniqueItems-pass", {"uniqueItems": True}, [1, 2], False, True),
        ("uniqueItems-fail", {"uniqueItems": True}, [1, 1], False, False),
        ("allOf-pass", {"allOf": [{"type": "integer"}, {"minimum": 2}]}, 3, False, True),
        ("allOf-fail", {"allOf": [{"type": "integer"}, {"minimum": 2}]}, 1, False, False),
        ("anyOf-pass", {"anyOf": [{"type": "integer"}, {"type": "string"}]}, "x", False, True),
        ("anyOf-fail", {"anyOf": [{"type": "integer"}, {"type": "string"}]}, None, False, False),
        ("oneOf-pass", {"oneOf": [{"type": "integer"}, {"minimum": 5}]}, 3, False, True),
        ("oneOf-fail", {"oneOf": [{"type": "integer"}, {"minimum": 5}]}, 7, False, False),
        ("not-pass", {"not": {"type": "string"}}, 1, False, True),
        ("not-fail", {"not": {"type": "string"}}, "x", False, False),
        ("if-then-pass", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 1, "v": 2}, False, True),
        ("if-then-fail", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 1}, False, False),
        ("if-nomatch-skip", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 2}, False, True),
        ("if-else-fail", {"if": {"properties": {"k": {"const": 1}}}, "else": {"required": ["v"]}}, {"k": 2}, False, False),
        ("ref-local", {"$defs": {"x": {"type": "integer"}}, "$ref": "#/$defs/x"}, 4, False, True),
        ("ref-local-fail", {"$defs": {"x": {"type": "integer"}}, "$ref": "#/$defs/x"}, "x", False, False),
        ("propertyNames-pass", {"propertyNames": {"enum": ["a"]}}, {"a": 1}, False, True),
        ("propertyNames-fail", {"propertyNames": {"enum": ["a"]}}, {"b": 1}, False, False),
        ("format-datetime-pass", {"format": "date-time"}, "2026-01-01T00:00:00Z", False, True),
        ("format-datetime-fail", {"format": "date-time"}, "not-a-date", False, False),
        ("format-unknown-ignored", {"format": "idn-email"}, "anything", False, True),
        ("strict-extra-fail", {"properties": {"a": {}}}, {"a": 1, "b": 2}, True, False),
        ("strict-extra-pass-nonstrict", {"properties": {"a": {}}}, {"a": 1, "b": 2}, False, True),
        ("strict-respects-explicit", {"properties": {"a": {}}, "additionalProperties": True}, {"a": 1, "b": 2}, True, True),
        ("strict-combinator-open", {"anyOf": [{"type": "object"}]}, {"a": 1}, True, True),
        ("ref-sibling-ignored", {"$ref": "#/$defs/x", "type": "string", "$defs": {"x": {"type": "integer"}}}, 5, False, True),
    ]

    def test_conformance_matrix(self):
        validation = load_artifact_validation()
        validate = validation.json_schema.validate
        for name, schema, instance, strict, expect_pass in self.CASES:
            with self.subTest(name=name):
                errors = validate(instance, schema, Path("conformance.json"), strict=strict)
                self.assertEqual(errors == [], expect_pass, errors[:1])

    def test_rejects_unsupported_keywords(self):
        validation = load_artifact_validation()
        validate = validation.json_schema.validate
        with self.assertRaises(validation.json_schema.SchemaError):
            validate({}, {"$dynamicRef": "#x"}, Path("conformance.json"))


class UpgradeTagSchemaMatrixTests(unittest.TestCase):
    """Real tag-vs-HEAD profile matrix (suite-only: needs the git history).

    Deliberately excluded from the mutation-sweep control set, which runs
    from a plain file copy without .git. The sweep's schema mutants are
    killed by the validator-level tests above instead.
    """

    @classmethod
    def setUpClass(cls):
        cls.gate6 = load_gate6()
        cls.validation = load_artifact_validation()
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.v071_dir = Path(cls._tmp.name) / "v071"
        completed = subprocess.run(
            [str(ROOT / "scripts/extract-era-schema-dir.sh"),
             "v0.7.1", str(cls.v071_dir)],
            capture_output=True, text=True, timeout=60)
        if completed.returncode != 0:
            raise AssertionError(
                f"era extract failed: {completed.stderr}")
        cls.tree_schema_dir = ROOT / "docs/schema"

    def test_fixture_passes_tag_schema(self):
        old_prof, _ = self.gate6.load_profile_schemas(
            self.v071_dir, self.tree_schema_dir)
        document = json.loads(self.gate6.PROFILE_FIXTURE.read_text())
        errors = self.validation.json_schema.validate(
            document, old_prof,
            Path("v0.7.1:docs/schema/observed-profile-v3.schema.json"),
            strict=False,
        )
        self.assertEqual(errors, [])

    def test_tag_schema_refuses_wrongid_missing(self):
        old_prof, _ = self.gate6.load_profile_schemas(
            self.v071_dir, self.tree_schema_dir)
        validate = self.validation.json_schema.validate
        tag_path = Path("v0.7.1:docs/schema/observed-profile-v3.schema.json")
        document = json.loads(self.gate6.PROFILE_FIXTURE.read_text())
        wrong_id = copy.deepcopy(document)
        wrong_id["schema"] = "wrong/schema"
        self.assertTrue(validate(wrong_id, old_prof, tag_path, strict=False))
        missing = copy.deepcopy(document)
        del missing["evidence"]
        self.assertTrue(validate(missing, old_prof, tag_path, strict=False))

    def test_head_schema_expected_failure_shape(self):
        _, new_prof = self.gate6.load_profile_schemas(
            self.v071_dir, self.tree_schema_dir)
        document = json.loads(self.gate6.PROFILE_FIXTURE.read_text())
        errors = self.validation.json_schema.validate(
            document, new_prof,
            Path("docs/schema/observed-profile-v3.schema.json"),
            strict=False,
        )
        self.assertEqual(errors, [])
        partial = copy.deepcopy(document)
        partial["evidence"]["coverage_retired_slots"] = 0
        errors = self.validation.json_schema.validate(
            partial, new_prof,
            Path("docs/schema/observed-profile-v3.schema.json"),
            strict=False,
        )
        self.assertEqual(
            sorted(errors),
            sorted(
                "$.evidence: property 'coverage_retired_slots' "
                f"depends on missing '{name}'"
                for name in (
                    "pid_descendant_gaps_admitted",
                    "member_stop_attached",
                    "member_stop_unattached",
                )
            ),
        )

    def test_head_schema_refuses_wrongid_missing(self):
        _, new_prof = self.gate6.load_profile_schemas(
            self.v071_dir, self.tree_schema_dir)
        validate = self.validation.json_schema.validate
        head_path = Path("docs/schema/observed-profile-v3.schema.json")
        document = json.loads(self.gate6.PROFILE_FIXTURE.read_text())
        wrong_id = copy.deepcopy(document)
        wrong_id["schema"] = "wrong/schema"
        self.assertTrue(validate(wrong_id, new_prof, head_path, strict=False))
        missing = copy.deepcopy(document)
        del missing["evidence"]
        self.assertTrue(validate(missing, new_prof, head_path, strict=False))


#: Minimal inventory schema for B1 unit tests whose scenarios hold no
#: new-only structural keys (the schema is never consulted; anything
#: consulted would refuse as undeclared).
_EMPTY_INVENTORY_SCHEMA = {"type": "object", "properties": {}}


class UpgradeGate6PureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate6 = load_gate6()

    def test_initial_result_has_exact_breaking_list_and_shape(self):
        result = self.gate6.initial_result()
        self.assertEqual(set(result), {"gate", "status", "checks", "breaking", "notes", "fail_reason"})
        self.assertEqual(result["gate"], 6)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["checks"], {})
        self.assertEqual(result["fail_reason"], "")
        self.assertEqual(
            result["breaking"],
            ["departed_use", "live_joint_feed_absent", "profile_evidence_fields"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                code = self.gate6.emit(Path(tmp), result, 0)
            self.assertEqual(code, 0)
            emitted = json.loads((Path(tmp) / "gate6-result.json").read_text())
        self.assertEqual(emitted, result)

    def test_b1_pins_are_exact(self):
        self.assertEqual(
            set(self.gate6.B1_KEYS),
            {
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
            },
        )

    def test_flatten_keys_unions_every_list_element(self):
        value = {
            "modules": [
                {"path": "one", "departed_use": None},
                {"path": "two", "extra": {"nested": 1}},
            ]
        }
        self.assertEqual(
            set(self.gate6.flatten_keys(value)),
            {
                "modules",
                "modules[0].path",
                "modules[0].departed_use",
                "modules[0].extra",
                "modules[0].extra.nested",
            },
        )

    def test_b1_delta_is_exact_in_both_directions(self):
        schema072 = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        old_keys = {"schema", "modules[0].path"}
        good_new = old_keys | set(self.gate6.B1_KEYS) | {
            "modules[0].departed_use.mechanisms[0].calls",
            "modules[0].departed_use.operations.calls",
        }
        values = {path: [0] for path in good_new - old_keys}
        values["modules[0].departed_use"] = [None]
        values["budgets.departed_use"] = [{}]
        values["budgets.native_departed"] = [{}]
        empty = {"v071": {}, "v072": {}}
        delta = self.gate6.evaluate_b1_delta(
            old_keys, good_new, empty, schema072, new_values=values)
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["unexpected"], set())
        self.assertEqual(delta["missing_b1"], set())

        missing = self.gate6.evaluate_b1_delta(
            old_keys, good_new - {"budgets.edges.folded"}, empty,
            schema072, new_values=values)
        self.assertEqual(missing["missing_b1"], {"budgets.edges.folded"})
        unexpected = self.gate6.evaluate_b1_delta(
            old_keys, good_new | {"modules[0].surprise"}, empty,
            schema072,
            new_values=dict(values, **{"modules[0].surprise": [1]}))
        self.assertEqual(
            unexpected["unexpected"],
            {"modules[0].surprise [undeclared in v0.7.2 schema]"})
        removed = self.gate6.evaluate_b1_delta(
            old_keys, good_new - {"modules[0].path"}, empty,
            schema072, new_values=values)
        self.assertEqual(removed["removed"], {"modules[0].path"})

    def test_b1_schema_undeclared_key_fails(self):
        schema072 = {"type": "object", "properties": {
            "a": {"type": "integer"}}}
        delta = self.gate6.evaluate_b1_delta(
            {"a"}, {"a", "b"}, {"v071": {}, "v072": {}}, schema072,
            new_values={"a": [1], "b": [2]})
        self.assertEqual(
            delta["unexpected"], {"b [undeclared in v0.7.2 schema]"})

    def test_b1_schema_declared_new_key_passes(self):
        schema072 = {"type": "object", "properties": {
            "a": {"type": "integer"},
            "b": {"type": "array", "items": {"type": "object",
                  "properties": {"c": {"type": "string"}}}},
        }}
        values = {"a": [1], "b": [[{"c": "x"}]], "b[0].c": ["x"]}
        # v071 side vacuous (None: no tag file, the live truth) ...
        delta = self.gate6.evaluate_b1_delta(
            {"a"}, {"a", "b", "b[0].c"}, {"v071": {}, "v072": {}},
            schema072, None, new_values=values)
        self.assertEqual(delta["unexpected"], set())
        # ... and explicitly absent from a present v071 schema.
        schema071 = {"type": "object", "properties": {
            "a": {"type": "integer"}}}
        delta = self.gate6.evaluate_b1_delta(
            {"a"}, {"a", "b", "b[0].c"}, {"v071": {}, "v072": {}},
            schema072, schema071, new_values=values)
        self.assertEqual(delta["unexpected"], set())

    def test_b1_schema_type_change_fails(self):
        schema071 = {"type": "object", "properties": {
            "b": {"type": "string"}}}
        schema072 = {"type": "object", "properties": {
            "b": {"type": "integer"}}}
        delta = self.gate6.evaluate_b1_delta(
            set(), {"b"}, {"v071": {}, "v072": {}}, schema072, schema071,
            new_values={"b": [1]})
        self.assertEqual(len(delta["unexpected"]), 1)
        self.assertIn("type change", next(iter(delta["unexpected"])))

    def test_b1_value_type_mismatch_fails(self):
        cases = [
            ("x", {"type": "integer"}),
            (None, {"type": "integer"}),
            (True, {"type": "integer"}),
            (1, {"type": "boolean"}),
            ([1], {"type": "object"}),
            ({"k": 1}, {"type": "array"}),
            (3.0, {"type": "integer"}),
        ]
        for value, declared in cases:
            with self.subTest(value=value, declared=declared):
                schema072 = {"type": "object",
                             "properties": {"b": declared}}
                delta = self.gate6.evaluate_b1_delta(
                    set(), {"b"}, {"v071": {}, "v072": {}},
                    schema072, None, new_values={"b": [value]})
                self.assertEqual(len(delta["unexpected"]), 1)
                entry = next(iter(delta["unexpected"]))
                self.assertIn("b [value", entry)

    def test_b1_value_type_match_passes(self):
        cases = [
            (1, {"type": "integer"}),
            (1, {"type": "number"}),
            (3.0, {"type": "number"}),
            (3.5, {"type": "number"}),
            (True, {"type": "boolean"}),
            (None, {"type": ["object", "null"]}),
            ("x", {"type": "string"}),
            ([], {"type": "array"}),
            ({}, {"type": "object"}),
            ("a", {"enum": ["a", "b"]}),
            (5, {"const": 5}),
        ]
        for value, declared in cases:
            with self.subTest(value=value, declared=declared):
                schema072 = {"type": "object",
                             "properties": {"b": declared}}
                delta = self.gate6.evaluate_b1_delta(
                    set(), {"b"}, {"v071": {}, "v072": {}},
                    schema072, None, new_values={"b": [value]})
                self.assertEqual(delta["unexpected"], set())

    def test_b1_typeless_declaration_refuses(self):
        for declared in ({"description": "typeless"},
                         {"$ref": "#/nowhere"}, True):
            with self.subTest(declared=declared):
                schema072 = {"type": "object",
                             "properties": {"b": declared}}
                delta = self.gate6.evaluate_b1_delta(
                    set(), {"b"}, {"v071": {}, "v072": {}},
                    schema072, None, new_values={"b": [1]})
                self.assertEqual(len(delta["unexpected"]), 1)
                self.assertIn(
                    "without a type", next(iter(delta["unexpected"])))

    def test_b1_multi_occurrence_value_refuses(self):
        doc = {"rows": [{"n": 1}, {"n": "x"}]}
        schema072 = {"type": "object", "properties": {
            "rows": {"type": "array", "items": {"type": "object",
                     "properties": {"n": {"type": "integer"}}}}}}
        keys = set(self.gate6.flatten_keys(doc))
        values = self.gate6.flatten_values(doc)
        delta = self.gate6.evaluate_b1_delta(
            set(), keys, {"v071": {}, "v072": {}}, schema072, None,
            new_values=values)
        self.assertEqual(len(delta["unexpected"]), 1)
        self.assertIn("rows[0].n [value", next(iter(delta["unexpected"])))

    def test_b1_values_map_must_cover_consulted_paths(self):
        schema072 = {"type": "object", "properties": {
            "b": {"type": "integer"}}}
        with self.assertRaises(ValueError):
            self.gate6.evaluate_b1_delta(
                set(), {"b"}, {"v071": {}, "v072": {}}, schema072,
                None, new_values={})

    def test_flatten_values_collects_across_elements(self):
        doc = {"rows": [{"n": 1}, {"n": 2}], "name": "x"}
        values = self.gate6.flatten_values(doc)
        self.assertEqual(values["rows[0].n"], [1, 2])
        self.assertEqual(values["name"], ["x"])
        self.assertEqual(values["rows"], [[{"n": 1}, {"n": 2}]])
        self.assertEqual(
            set(values), set(self.gate6.flatten_keys(doc)))

    def test_json_value_type_edges(self):
        typeof = self.gate6.json_value_type
        self.assertEqual(typeof(None), "null")
        self.assertEqual(typeof(True), "boolean")
        self.assertEqual(typeof(False), "boolean")
        self.assertEqual(typeof(1), "integer")
        self.assertEqual(typeof(3.0), "number")
        self.assertEqual(typeof("x"), "string")
        self.assertEqual(typeof([]), "array")
        self.assertEqual(typeof({}), "object")

    def test_json_value_type_matches_validator(self):
        mine = self.gate6.json_value_type
        theirs = load_artifact_validation().json_schema._type_name
        values = (None, True, False, 0, 1, -5, 3.0, 3.5, "", "x",
                  [], [1], {}, {"a": 1})
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(mine(value), theirs(value))

    def test_shipped_schema_has_no_ambiguous_branches(self):
        # The resolver takes the first matching anyOf/oneOf branch
        # and the value check unions branch types; this pins that the
        # shipped schema never offers two branches of one kind
        # (object, array, scalar type, enum or const) at one node,
        # so first-match and union both stay exact.
        schema = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        bad = []

        def kind_of(branch):
            if branch.get("type") == "object" or "properties" in branch:
                return "object"
            if branch.get("type") == "array" or "items" in branch:
                return "array"
            declared = branch.get("type")
            if isinstance(declared, str):
                return declared
            if "enum" in branch:
                return "enum"
            if "const" in branch:
                return "const"
            return "other"

        def walk(node, path):
            if isinstance(node, dict):
                for key in ("anyOf", "oneOf"):
                    branches = node.get(key)
                    if not isinstance(branches, list):
                        continue
                    kinds = [kind_of(b) for b in branches
                             if isinstance(b, dict)]
                    if len(set(kinds)) != len(kinds):
                        bad.append(path)
                for key, child in node.items():
                    walk(child, f"{path}/{key}" if path else key)
            elif isinstance(node, list):
                for child in node:
                    walk(child, path)

        walk(schema, "")
        self.assertEqual(bad, [])

    def test_b1_keys_declared_in_shipped_schema(self):
        schema072 = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        for path in sorted(self.gate6.B1_KEYS):
            with self.subTest(path=path):
                node = self.gate6.schema_subschema_for(schema072, path)
                self.assertIsNotNone(node, path)

    def test_b1_departed_content_declared_in_shipped_schema(self):
        schema072 = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        for path in ("modules[0].departed_use.mechanisms[0].calls",
                     "modules[0].departed_use.operations.calls"):
            with self.subTest(path=path):
                ok, reason = self.gate6.schema_allows_new_key(
                    path, schema072, None)
                self.assertTrue(ok, reason)

    def test_b1_timing_only_reason_absence_is_not_a_removal(self):
        prefix = "modules[0].unbound_use.reasons"
        vocabs = {"v071": {prefix: ["no_mapping_edge"]},
                  "v072": {prefix: ["no_mapping_edge"]}}
        delta = self.gate6.evaluate_b1_delta(
            {prefix, f"{prefix}.no_mapping_edge"}, {prefix}, vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["removed_unknown"], set())

    def test_b1_reason_node_absence_passes(self):
        prefix = "modules[0].unbound_use.reasons"
        vocabs = {"v071": {prefix: ["no_mapping_edge"]},
                  "v072": {prefix: ["no_mapping_edge"]}}
        delta = self.gate6.evaluate_b1_delta(
            {prefix, f"{prefix}.no_mapping_edge"}, set(), vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["removed_unknown"], set())

    def test_b1_dynamic_mapping_leaves_are_not_compared(self):
        old_keys = {"modules[0].departed_use.mapping.reasons",
                    "modules[0].departed_use.mapping.reasons.pid reused: x"}
        new_keys = set()
        delta = self.gate6.evaluate_b1_delta(
            old_keys, new_keys, {"v071": {}, "v072": {}},
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["removed_unknown"], set())

    def test_b1_unexpected_reason_fails(self):
        prefix = "modules[0].unbound_use.reasons"
        vocabs = {"v071": {prefix: []}, "v072": {prefix: []}}
        delta = self.gate6.evaluate_b1_delta(
            {prefix}, {prefix, f"{prefix}.zzz_new"}, vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["unexpected"], {f"{prefix}.zzz_new"})

    def test_b1_vocabularies_match_across_eras(self):
        committed = json.loads(self.gate6.VOCABULARIES_MANIFEST.read_text())
        # Legitimate v072 additions vs the v0.7.1 tag (live-binds refused
        # when hook and admission clocks are incomparable). Any other
        # drift still fails below.
        known_added = {
            "modules[0].unbound_use.reasons": {"clocks_incomparable"},
            "observation.native_witnesses.unbound_reasons": {
                "clocks_incomparable"
            },
        }
        for prefix, labels in committed["v072"].items():
            self.assertEqual(
                sorted(labels),
                sorted(
                    set(committed["v071"][prefix])
                    | known_added.get(prefix, set())
                ),
            )

    def test_admission_parity_entries_shortfall_fails(self):
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=10)
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = write_ledger_dir(Path(tmp) / "old")
            new_dir = write_ledger_dir(Path(tmp) / "new")
            _, old_payload, _ = self.gate6.validate_ledger(old_dir, "old")
            _, new_payload, _ = self.gate6.validate_ledger(new_dir, "new")
            ok, detail, _ = self.gate6.admission_parity(
                old, new, old_payload, new_payload, post_stop=True)
        self.assertFalse(ok)
        self.assertIn("entry shortfall", detail)
        self.assertIn("both-measured", detail)

    def test_b1_vocab_removed_unexercised_fails(self):
        prefix = "modules[0].unbound_use.reasons"
        removed = self.gate6.vocab_removed_labels(
            {prefix: ["gone"]}, {prefix: []})
        self.assertEqual(removed, {f"{prefix}.gone"})

    def test_b1_vocab_removed_equal_passes(self):
        prefix = "modules[0].unbound_use.reasons"
        labels = ["a", "b"]
        removed = self.gate6.vocab_removed_labels(
            {prefix: labels}, {prefix: list(labels)})
        self.assertEqual(removed, set())

    def test_b1_vocabularies_loader_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            vocabs, error = self.gate6.load_reason_vocabularies(missing)
            self.assertIsNone(vocabs)
            self.assertTrue(error)
            garbage = Path(tmp) / "garbage.json"
            garbage.write_text("{nope")
            vocabs, error = self.gate6.load_reason_vocabularies(garbage)
            self.assertIsNone(vocabs)
            self.assertTrue(error)
            nonobject = Path(tmp) / "nonobject.json"
            nonobject.write_text("[1, 2]")
            vocabs, error = self.gate6.load_reason_vocabularies(nonobject)
            self.assertIsNone(vocabs)
            self.assertTrue(error)
            mismatch = Path(tmp) / "mismatch.json"
            mismatch.write_text(json.dumps({"v071": {}, "v072": {}}))
            vocabs, error = self.gate6.load_reason_vocabularies(mismatch)
            self.assertIsNone(vocabs)
            self.assertTrue(error)
            nonstrings = Path(tmp) / "nonstrings.json"
            bad = {era: {prefix: [1] for prefix in self.gate6.REASON_MAP_PREFIXES}
                   for era in ("v071", "v072")}
            nonstrings.write_text(json.dumps(bad))
            vocabs, error = self.gate6.load_reason_vocabularies(nonstrings)
            self.assertIsNone(vocabs)
            self.assertTrue(error)
            vocabs, error = self.gate6.load_reason_vocabularies()
            self.assertEqual(error, "")
            self.assertEqual(set(vocabs), {"v071", "v072"})

    def test_b1_removed_reason_fails(self):
        vocabs = {"v071": {"modules[0].unbound_use.reasons": ["gone"]},
                  "v072": {"modules[0].unbound_use.reasons": []}}
        delta = self.gate6.evaluate_b1_delta(
            {"modules[0].unbound_use.reasons",
             "modules[0].unbound_use.reasons.gone"},
            {"modules[0].unbound_use.reasons"}, vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"],
                         {"modules[0].unbound_use.reasons.gone"})

    def test_b1_renamed_reason_fails(self):
        vocabs = {"v071": {"modules[0].unbound_use.reasons": ["old_name"]},
                  "v072": {"modules[0].unbound_use.reasons": ["new_name"]}}
        delta = self.gate6.evaluate_b1_delta(
            {"modules[0].unbound_use.reasons",
             "modules[0].unbound_use.reasons.old_name"},
            {"modules[0].unbound_use.reasons"}, vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"],
                         {"modules[0].unbound_use.reasons.old_name"})

    def test_b1_unknown_reason_fails_closed(self):
        vocabs = {"v071": {"modules[0].unbound_use.reasons": []},
                  "v072": {"modules[0].unbound_use.reasons": []}}
        delta = self.gate6.evaluate_b1_delta(
            {"modules[0].unbound_use.reasons",
             "modules[0].unbound_use.reasons.zzz_forged"},
            {"modules[0].unbound_use.reasons"}, vocabs,
            _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["removed_unknown"],
                         {"modules[0].unbound_use.reasons.zzz_forged"})

    def test_b1_admission_emptiness_detected(self):
        old_keys = {"modules[0].path", "instances[0].caller",
                    "semantic_edges[0].caller"}
        new_keys = {"modules[0].path"}
        vocabs = {"v071": {}, "v072": {}}
        delta = self.gate6.evaluate_b1_delta(
            old_keys, new_keys, vocabs, _EMPTY_INVENTORY_SCHEMA, new_values={})
        self.assertEqual(delta["removed"],
                         {"instances[0].caller", "semantic_edges[0].caller"})

    def test_reason_membership_uses_enum_not_description(self):
        schema = {
            "properties": {
                "reason": {
                    "enum": ["none"],
                    "description": "mentions live_joint_feed_absent only in prose",
                }
            }
        }
        self.assertFalse(self.gate6.schema_reason_has(schema, "live_joint_feed_absent"))
        schema["properties"]["reason"]["enum"].append("live_joint_feed_absent")
        self.assertTrue(self.gate6.schema_reason_has(schema, "live_joint_feed_absent"))

    def test_cbom_properties_are_typed_exactly(self):
        doc = {
            "metadata": {
                "properties": [
                    {"name": "p11scope:object_observations", "value": "partial (live_joint_feed_absent)"},
                    {"name": "unrelated", "value": "x"},
                ]
            }
        }
        props = self.gate6.cbom_properties(doc)
        self.assertEqual(
            props["p11scope:object_observations"], "partial (live_joint_feed_absent)"
        )
        self.assertEqual(props["unrelated"], "x")

    def test_run_timeout_is_a_typed_failure_result(self):
        completed = self.gate6.run(
            [sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.2
        )
        self.assertEqual(completed.returncode, 124)
        self.assertIn("timeout", completed.stderr)

    def test_key_exists_recurses_typed_json(self):
        self.assertTrue(self.gate6.key_exists({"a": [{"departed_use": None}]}, "departed_use"))
        self.assertFalse(self.gate6.key_exists({"a": [{"other": "departed_use"}]}, "departed_use"))

    def test_diff_zero_requires_typed_empty_changes(self):
        source = substantive_inventory()
        good = valid_diff_document(source, source)
        self.assertTrue(self.gate6.diff_zero_same(good))
        changed = copy.deepcopy(good)
        changed["application_changes"] = [{"x": 1}]
        self.assertFalse(self.gate6.diff_zero_same(changed))
        changed = copy.deepcopy(good)
        changed["module_path_changes"] = [{"x": 1}]
        self.assertFalse(self.gate6.diff_zero_same(changed))
        changed = copy.deepcopy(good)
        changed["schema"] = "other"
        self.assertFalse(self.gate6.diff_zero_same(changed))
        self.assertFalse(self.gate6.diff_zero_same({"schema": "p11scope/inventory-diff/v1"}))

    def test_live_joint_render_requires_exact_reason(self):
        doc = {
            "metadata": {
                "properties": [
                    {
                        "name": "p11scope:object_observations",
                        "value": "partial (live_joint_feed_absent)",
                    }
                ]
            }
        }
        self.assertTrue(self.gate6.cbom_live_joint_rendered(doc))
        bogus = {
            "metadata": {
                "properties": [
                    {"name": "p11scope:object_observations", "value": "partial (bogus_reason)"}
                ]
            }
        }
        self.assertFalse(self.gate6.cbom_live_joint_rendered(bogus))

    def test_profile_markers_require_exact_window_and_note(self):
        note = (
            "profile input: mechanisms are capture-global, without caller, usage-edge or key linkage"
        )
        doc = {
            "metadata": {
                "properties": [
                    {"name": "p11scope:source_schema", "value": "p11scope/observed-profile/v3"},
                    {
                        "name": "p11scope:window",
                        "value": "2026-01-01T00:00:00Z..2026-01-01T00:00:01Z (capture wall clock)",
                    },
                    {"name": "p11scope:profile_note", "value": note},
                ]
            }
        }
        self.assertTrue(self.gate6.cbom_profile_markers_present(doc))
        changed = json.loads(json.dumps(doc))
        changed["metadata"]["properties"][1]["value"] = "other"
        self.assertFalse(self.gate6.cbom_profile_markers_present(changed))

    def _write_schema_dir(self, base, marker):
        names = [
            "observed-profile-v3.schema.json",
            "inventory-v1-object-observations.schema.json",
            "inventory-v1-object-observations-v2.schema.json",
            "inventory-v1-object-observations-v3.schema.json",
            "inventory-v1-object-observations-v4.schema.json",
            "inventory-v1-object-observations-v5.schema.json",
        ]
        for name in names:
            (base / name).write_text(json.dumps({"marker": marker}))
        return names

    def test_schema_dir_loaders_round_trip_era_sets(self):
        # B2/B3 era inputs come from delivered dirs (git-less hosts):
        # the loaders read the fixed 6-file layout per era, keyed by
        # repo-relative name, without calling git.
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = Path(tmp) / "old"
            new_dir = Path(tmp) / "new"
            old_dir.mkdir()
            new_dir.mkdir()
            self._write_schema_dir(old_dir, "old")
            self._write_schema_dir(new_dir, "new")
            old_obs, new_obs = self.gate6.load_object_observation_schemas(
                old_dir, new_dir)
            self.assertEqual(
                set(old_obs),
                {f"docs/schema/{name}" for name in (
                    "inventory-v1-object-observations.schema.json",
                    "inventory-v1-object-observations-v2.schema.json",
                    "inventory-v1-object-observations-v3.schema.json",
                    "inventory-v1-object-observations-v4.schema.json",
                    "inventory-v1-object-observations-v5.schema.json")})
            self.assertEqual(
                old_obs["docs/schema/inventory-v1-object-observations.schema.json"],
                {"marker": "old"})
            self.assertEqual(
                new_obs["docs/schema/inventory-v1-object-observations-v5.schema.json"],
                {"marker": "new"})
            old_prof, new_prof = self.gate6.load_profile_schemas(
                old_dir, new_dir)
            self.assertEqual(old_prof, {"marker": "old"})
            self.assertEqual(new_prof, {"marker": "new"})

    def test_b1_removed_skips_schema_allowed_omission(self):
        # Ruling: a path is removed only when the candidate schema no
        # longer allows it. Old-only occurrence content the schema
        # still declares (unbound_use subtree) is not removal.
        schema = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        old_only = {
            "modules[0].unbound_use.entries",
            "modules[0].unbound_use.executables[0].calls_at_least",
            "modules[0].unbound_use.executables[0].dev",
            "modules[0].unbound_use.executables[0].dev.major",
            "modules[0].unbound_use.executables[0].exe",
            "modules[0].unbound_use.images",
            "modules[0].unbound_use.pids[0].pid_host",
            "modules[0].unbound_use.rows",
        }
        vocabs, error = self.gate6.load_reason_vocabularies()
        self.assertEqual(error, "")
        delta = self.gate6.evaluate_b1_delta(
            set(old_only), set(), vocabs, schema, None, new_values={})
        self.assertEqual(delta["removed"], set())
        self.assertEqual(delta["removed_unknown"], set())

    def test_b1_removed_when_schema_withdraws_path(self):
        # The kept tripwire direction: old-only paths the candidate
        # schema no longer declares are still removed (fail).
        schema = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        old_only = {
            "modules[0].unbound_use.entries",
            "modules[0].unbound_use.executables[0].calls_at_least",
        }
        narrowed = copy.deepcopy(schema)
        del narrowed["properties"]["modules"]["items"]["properties"][
            "unbound_use"]
        vocabs, error = self.gate6.load_reason_vocabularies()
        self.assertEqual(error, "")
        delta = self.gate6.evaluate_b1_delta(
            set(old_only), set(), vocabs, narrowed, None, new_values={})
        self.assertEqual(delta["removed"], set(old_only))

    def test_report_usage_totals_accounts_each_facet(self):
        # Observed-use accounting per report: attributed row counts +
        # departed-counted aggregate + unbound entries.
        cases = [
            ({"edges": [{"entries": {"count": 48}},
                         {"entries": {"count": 0}}],
              "modules": []},
             {"attributed": 48, "departed": 0, "unbound": 0,
              "total": 48}),
            ({"edges": [],
              "modules": [{"departed_use": {"entries": {"count": 486}}}]},
             {"attributed": 0, "departed": 486, "unbound": 0,
              "total": 486}),
            ({"edges": [],
              "modules": [{"unbound_use": {"entries": 82}}]},
             {"attributed": 0, "departed": 0, "unbound": 82,
              "total": 82}),
            ({"edges": [{"entries": {"count": 50}}],
              "modules": [{"departed_use": {"entries": {"count": 400}},
                            "unbound_use": {"entries": 7}}]},
             {"attributed": 50, "departed": 400, "unbound": 7,
              "total": 457}),
            ({"edges": [{"entries": {"count": True}},
                         {"entries": {"count": "x"}},
                         {"entries": {}}],
              "modules": [{"departed_use": {"entries": {"count": None}}},
                          {"unbound_use": {}},
                          {}]},
             {"attributed": 0, "departed": 0, "unbound": 0,
              "total": 0}),
        ]
        for document, expected in cases:
            with self.subTest(document=document):
                self.assertEqual(
                    self.gate6.report_usage_totals(document), expected)

    def test_schema_dir_loaders_refuse_typed(self):
        # Missing dirs/files and bad JSON refuse (fail closed); the
        # gate maps these to b2_schemas/b3_schemas check failures.
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = Path(tmp) / "old"
            new_dir = Path(tmp) / "new"
            old_dir.mkdir()
            new_dir.mkdir()
            self._write_schema_dir(old_dir, "old")
            self._write_schema_dir(new_dir, "new")
            with self.assertRaises(OSError):
                self.gate6.load_object_observation_schemas(
                    Path(tmp) / "absent", new_dir)
            (new_dir / "inventory-v1-object-observations.schema.json").write_text(
                "{broken")
            with self.assertRaises(json.JSONDecodeError):
                self.gate6.load_object_observation_schemas(old_dir, new_dir)
            (old_dir / "observed-profile-v3.schema.json").unlink()
            with self.assertRaises(OSError):
                self.gate6.load_profile_schemas(old_dir, new_dir)


class UpgradeGate6LedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate6 = load_gate6()

    def test_ledger_missing_dir_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _, detail = self.gate6.validate_ledger(
                Path(tmp) / "absent", "old")
        self.assertFalse(ok)
        self.assertIn("ledger missing:", detail)
        self.assertIn("old", detail)

    def test_ledger_missing_final_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger", no_final=True)
            ok, _, detail = self.gate6.validate_ledger(ledger, "new")
        self.assertFalse(ok)
        self.assertIn("final", detail)

    def test_ledger_missing_attach_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger", no_attach=True)
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("attach", detail)

    def test_ledger_scale_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger", n=9)
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("child_count", detail)

    def test_ledger_shortfall_refuses_naming_crashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger", crashed=(3,))
            ok, _, detail = self.gate6.validate_ledger(ledger, "new")
        self.assertFalse(ok)
        self.assertIn("completed=9", detail)
        self.assertIn("#3", detail)

    def test_ledger_incomplete_child_file_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger", missing=(5,))
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("child-05", detail)

    def test_ledger_record_untyped_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger")
            record = json.loads((ledger / "child-02.json").read_text())
            del record["pid"]
            (ledger / "child-02.json").write_text(json.dumps(record))
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("child-02", detail)

    def test_ledger_duplicate_pid_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            pids = [4242 + i for i in range(10)]
            pids[5] = pids[3]
            ledger = write_ledger_dir(Path(tmp) / "ledger", pids=pids)
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("duplicate pid", detail)

    def test_ledger_shifted_index_set_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(Path(tmp) / "ledger")
            for i in range(10):
                record = json.loads(
                    (ledger / f"child-{i:02d}.json").read_text())
                record["index"] = i + 10
                (ledger / f"child-{i + 10:02d}.json").write_text(
                    json.dumps(record))
                (ledger / f"child-{i:02d}.json").unlink()
            final = json.loads((ledger / "final.json").read_text())
            final["children"] = list(range(10, 20))
            (ledger / "final.json").write_text(json.dumps(final))
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("index set", detail)

    def test_ledger_completed_crosscheck_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(
                Path(tmp) / "ledger", crashed=(3,),
                final_overrides={"completed": 10})
            ok, _, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertFalse(ok)
        self.assertIn("completed", detail)

    def test_ledger_valid_passes_with_children_and_attach(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = write_ledger_dir(
                Path(tmp) / "ledger", attach_mono=1000.0)
            ok, payload, detail = self.gate6.validate_ledger(ledger, "old")
        self.assertTrue(ok, detail)
        self.assertEqual(len(payload["children"]), LEDGER_CHILD_COUNT)
        self.assertEqual(payload["children"][0]["pid"], 4242)
        self.assertEqual(payload["attach_mono"], 1000.0)

    def test_before_admission_window_classifies_from_timing(self):
        children = [
            ledger_child_record(0, 4242, 1001.0),
            ledger_child_record(1, 4243, 1010.0),
        ]
        early = self.gate6.before_admission_set(children, 1000.0)
        self.assertEqual(early, {0})

    def test_child_account_tier_is_identity_only(self):
        # Tiers ignore usage: an unmeasured row is still a row, an
        # unmeasured fold is still folded. Measurement is a separate axis.
        doc = ledgered_doc(
            n_rows=2, measured=False, folded_pids=(4244,),
            departed_measured=False, gap_pids=(4245,))
        tier_of = self.gate6.child_account_tier
        self.assertEqual(tier_of(doc, 4242), "row")
        self.assertEqual(tier_of(doc, 4243), "row")
        self.assertEqual(tier_of(doc, 4244), "folded")
        self.assertEqual(tier_of(doc, 4245), "gap")
        self.assertEqual(tier_of(doc, 4999), "absent")

    def test_child_usage_measured(self):
        # F1: measured means a per-child record with an exact count
        # from that child. Rows measure through their observed edge;
        # folds carry no per-child record (the departed aggregate is
        # shared), so folded children are always unmeasured — even
        # with a counted aggregate.
        doc = ledgered_doc(
            n_rows=2, folded_pids=(4244,), gap_pids=(4245,))
        usage_of = self.gate6.child_usage
        self.assertEqual(
            usage_of(doc, 4242, "row", post_stop=True), (True, 48, None))
        self.assertEqual(
            usage_of(doc, 4244, "folded", post_stop=True),
            (False, None, "tier:folded"))
        self.assertEqual(
            usage_of(doc, 4245, "gap", post_stop=True),
            (False, None, "tier:gap"))
        self.assertEqual(
            usage_of(doc, 4999, "absent", post_stop=True),
            (False, None, "tier:absent"))
        self.assertEqual(
            usage_of(doc, 4242, "row", post_stop=False),
            (False, None, "post_stop"))
        dark = ledgered_doc(
            n_rows=2, measured=False, folded_pids=(4244,),
            departed_measured=False)
        self.assertEqual(
            usage_of(dark, 4242, "row", post_stop=True),
            (False, None, "entries.observation"))
        self.assertEqual(
            usage_of(dark, 4244, "folded", post_stop=True),
            (False, None, "tier:folded"))

    def test_source_linkage_resolves_each_pid_own_row(self):
        # Source linkage: each ledger pid measures its OWN row's edge
        # (ledger pid -> caller id -> edge caller), never a sibling's.
        # Two exact rows with heterogeneous counts pin the lookup;
        # a mislinked edge (caller id with no row) is unmeasured.
        doc = ledgered_doc(n_rows=2)
        doc["edges"][1]["entries"]["count"] = 96
        usage_of = self.gate6.child_usage
        self.assertEqual(
            usage_of(doc, 4242, "row", post_stop=True), (True, 48, None))
        self.assertEqual(
            usage_of(doc, 4243, "row", post_stop=True), (True, 96, None))
        mislinked = copy.deepcopy(doc)
        mislinked["edges"][1]["caller"] = "c9"
        self.assertEqual(
            usage_of(mislinked, 4243, "row", post_stop=True),
            (False, None, "edges"))

    def test_live_exact_fixture_sha256_pinned(self):
        # The "verbatim live v0.7.2 edge" provenance claim is a typed
        # pin, not a docstring: these exact bytes hashed to this
        # digest when committed (sha256sum of the fixture file).
        data = (
            ROOT / "tests/fixtures/upgrade/live-exact-entries.json"
        ).read_bytes()
        self.assertEqual(
            hashlib.sha256(data).hexdigest(),
            LIVE_EXACT_FIXTURE_SHA256)

    def test_measured_reads_live_in_one_function(self):
        # F1 class closure, mechanical: usage counts may be read only
        # inside child_usage. Any other site reaching for report
        # usage counts (rows, edges, coverage, aggregates) fails here.
        # Docstrings and full key paths never match: only exact
        # single-word constants count. The canonical exact-shape key
        # sets are the named exception: they declare the allowlist,
        # they never read a report.
        source = (ROOT / "scripts/upgrade-gate6.py").read_text()
        tree = ast.parse(source)
        forbidden = {
            "count", "counts", "entries", "coverage", "counted",
            "witnessed", "watched_no_use", "calls", "errors",
            "state", "lossy", "saturated", "cap", "since_ns",
            "until_ns", "first_ns", "first_seen_ns", "last_seen_ns",
            "in_flight", "observation",
        }
        allowlist_assigns = {"EXACT_ENTRIES_KEYS", "EXACT_COVERAGE_KEYS"}
        # report_usage_totals is the ruling-ordered exception: raw
        # per-report accounting (not measured comparison) must read
        # entries/count outside child_usage. Narrow to exactly those
        # two words; any other usage word there still fails.
        totals_reader = "report_usage_totals"
        totals_words = {"entries", "count"}
        offenders = []

        def is_allowlist_assign(node):
            return (
                isinstance(node, ast.Assign)
                and any(
                    isinstance(target, ast.Name)
                    and target.id in allowlist_assigns
                    for target in node.targets
                )
            )

        def visit(node, func):
            for child in ast.iter_child_nodes(node):
                if is_allowlist_assign(child):
                    continue
                if isinstance(child, ast.FunctionDef):
                    visit(child, child.name)
                elif (
                    isinstance(child, ast.Constant)
                    and isinstance(child.value, str)
                    and child.value in forbidden
                    and func != "child_usage"
                    and not (
                        func == totals_reader
                        and child.value in totals_words
                    )
                ):
                    offenders.append(
                        (func or "<module>", child.lineno, child.value))
                else:
                    visit(child, func)

        visit(tree, None)
        self.assertEqual(offenders, [])

    def test_exact_shape_matches_shipped_schema(self):
        # The canonical exact-shape key sets are derived mechanically
        # from the product's own shipped schema: they equal the
        # required entries keys and the required counted-coverage keys
        # (additionalProperties is false at both levels, so no extra
        # or missing key is an exact edge).
        schema = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        entries_schema = (
            schema["properties"]["edges"]["items"]["properties"]["entries"]
        )
        self.assertFalse(entries_schema["additionalProperties"])
        self.assertEqual(
            set(self.gate6.EXACT_ENTRIES_KEYS),
            set(entries_schema["required"]),
        )
        coverage_schema = entries_schema["properties"]["coverage"]["anyOf"][0]
        self.assertFalse(coverage_schema["additionalProperties"])
        self.assertEqual(
            set(self.gate6.EXACT_COVERAGE_KEYS),
            set(coverage_schema["required"]),
        )
        self.assertEqual(self.gate6.EXACT_EDGE_CAP, 18446744073709551615)

    def test_child_usage_reads_only_canonical_keys(self):
        # Inverted mechanical pin: child_usage reads no report key
        # outside the canonical exact shape (plus the document
        # navigation keys that reach the edge), and it reads every
        # canonical key (key-set equality plus one value/type rule
        # per key).
        source = (ROOT / "scripts/upgrade-gate6.py").read_text()
        tree = ast.parse(source)
        canonical = set(self.gate6.EXACT_ENTRIES_KEYS) | set(
            self.gate6.EXACT_COVERAGE_KEYS
        )
        navigation = {
            "callers", "edges", "caller", "pid", "id", "entries",
            "coverage",
        }
        read = set()

        def visit(node, inside):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.FunctionDef):
                    visit(child, child.name == "child_usage")
                else:
                    if inside:
                        if (
                            isinstance(child, ast.Call)
                            and isinstance(child.func, ast.Attribute)
                            and child.func.attr == "get"
                            and child.args
                            and isinstance(child.args[0], ast.Constant)
                            and isinstance(child.args[0].value, str)
                        ):
                            read.add(child.args[0].value)
                        elif (
                            isinstance(child, ast.Subscript)
                            and isinstance(child.slice, ast.Constant)
                            and isinstance(child.slice.value, str)
                        ):
                            read.add(child.slice.value)
                    visit(child, inside)

        visit(tree, False)
        self.assertEqual(
            read - canonical - navigation, set(),
            f"child_usage reads non-canonical keys: {sorted(read - canonical - navigation)}",
        )
        self.assertEqual(
            canonical - read, set(),
            f"canonical keys never read: {sorted(canonical - read)}",
        )

    def test_exact_shape_table_from_live_edge(self):
        # Canonical exact shape, table-driven off the real live
        # v0.7.2 edge: the clean edge measures; every one-key
        # mutation (remove, change value, wrong type, plus one extra
        # key per level) is unmeasured with a typed reason naming the
        # first mismatching key.
        clean = live_exact_entries()
        measured, count, reason = self.gate6.child_usage(
            exact_shape_doc(clean), LIVE_EXACT_PID, "row", post_stop=True)
        self.assertTrue(measured, reason)
        self.assertEqual(count, LIVE_EXACT_COUNT)
        self.assertIsNone(reason)
        cap = 18446744073709551615
        live_first = clean["first_seen_ns"]
        live_last = clean["last_seen_ns"]

        def remove(path):
            def apply(entries):
                node = entries
                for key in path[:-1]:
                    node = node[key]
                del node[path[-1]]
            return apply

        def set_value(path, value):
            def apply(entries):
                node = entries
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
            return apply

        cases = [
            ("count remove", remove(("count",)), "entries.count"),
            ("count zero", set_value(("count",), 0), "entries.count"),
            ("count negative", set_value(("count",), -1), "entries.count"),
            ("count bool", set_value(("count",), True), "entries.count"),
            ("count str", set_value(("count",), "504"), "entries.count"),
            ("count float", set_value(("count",), 5.0), "entries.count"),
            ("count null", set_value(("count",), None), "entries.count"),
            ("count at cap", set_value(("count",), cap), "entries.count"),
            ("count over cap",
             set_value(("count",), cap + 1), "entries.count"),
            ("cap remove", remove(("cap",)), "entries.cap"),
            ("cap zero", set_value(("cap",), 0), "entries.cap"),
            ("cap below count",
             set_value(("cap",), LIVE_EXACT_COUNT - 1), "entries.cap"),
            ("cap str", set_value(("cap",), str(cap)), "entries.cap"),
            ("cap null", set_value(("cap",), None), "entries.cap"),
            ("saturated remove", remove(("saturated",)),
             "entries.saturated"),
            ("saturated true", set_value(("saturated",), True),
             "entries.saturated"),
            ("saturated int", set_value(("saturated",), 0),
             "entries.saturated"),
            ("saturated str", set_value(("saturated",), "false"),
             "entries.saturated"),
            ("first_seen remove", remove(("first_seen_ns",)),
             "entries.first_seen_ns"),
            ("first_seen null", set_value(("first_seen_ns",), None),
             "entries.first_seen_ns"),
            ("first_seen str",
             set_value(("first_seen_ns",), str(live_first)),
             "entries.first_seen_ns"),
            ("first_seen bool", set_value(("first_seen_ns",), True),
             "entries.first_seen_ns"),
            ("first_seen negative", set_value(("first_seen_ns",), -1),
             "entries.first_seen_ns"),
            ("first_seen after last",
             set_value(("first_seen_ns",), live_last + 1),
             "entries.first_seen_ns"),
            ("last_seen remove", remove(("last_seen_ns",)),
             "entries.last_seen_ns"),
            ("last_seen null", set_value(("last_seen_ns",), None),
             "entries.last_seen_ns"),
            ("last_seen negative", set_value(("last_seen_ns",), -5),
             "entries.last_seen_ns"),
            ("last_seen float", set_value(("last_seen_ns",), 1.5),
             "entries.last_seen_ns"),
            ("in_flight remove", remove(("in_flight",)),
             "entries.in_flight"),
            ("in_flight true", set_value(("in_flight",), True),
             "entries.in_flight"),
            ("in_flight int", set_value(("in_flight",), 0),
             "entries.in_flight"),
            ("in_flight str", set_value(("in_flight",), "false"),
             "entries.in_flight"),
            ("observation remove", remove(("observation",)),
             "entries.observation"),
            ("observation unknown",
             set_value(("observation",),
                       "unknown (usage observation unavailable)"),
             "entries.observation"),
            ("observation null", set_value(("observation",), None),
             "entries.observation"),
            ("observation int", set_value(("observation",), 0),
             "entries.observation"),
            ("coverage remove", remove(("coverage",)), "entries.coverage"),
            ("coverage null", set_value(("coverage",), None),
             "entries.coverage"),
            ("coverage list", set_value(("coverage",), []),
             "entries.coverage"),
            ("entries extra key",
             set_value(("bogus",), 1), "entries.bogus"),
            ("state remove", remove(("coverage", "state")),
             "entries.coverage.state"),
            ("state witnessed",
             set_value(("coverage", "state"), "witnessed"),
             "entries.coverage.state"),
            ("state unknown",
             set_value(("coverage", "state"), "unknown"),
             "entries.coverage.state"),
            ("state null", set_value(("coverage", "state"), None),
             "entries.coverage.state"),
            ("since remove", remove(("coverage", "since_ns")),
             "entries.coverage.since_ns"),
            ("since null", set_value(("coverage", "since_ns"), None),
             "entries.coverage.since_ns"),
            ("since str", set_value(("coverage", "since_ns"), "0"),
             "entries.coverage.since_ns"),
            ("since bool", set_value(("coverage", "since_ns"), True),
             "entries.coverage.since_ns"),
            ("since negative", set_value(("coverage", "since_ns"), -1),
             "entries.coverage.since_ns"),
            ("until remove", remove(("coverage", "until_ns")),
             "entries.coverage.until_ns"),
            ("until zero", set_value(("coverage", "until_ns"), 0),
             "entries.coverage.until_ns"),
            ("until str", set_value(("coverage", "until_ns"), "x"),
             "entries.coverage.until_ns"),
            ("first_ns remove", remove(("coverage", "first_ns")),
             "entries.coverage.first_ns"),
            ("first_ns zero", set_value(("coverage", "first_ns"), 0),
             "entries.coverage.first_ns"),
            ("lossy remove", remove(("coverage", "lossy")),
             "entries.coverage.lossy"),
            ("lossy true", set_value(("coverage", "lossy"), True),
             "entries.coverage.lossy"),
            ("lossy null", set_value(("coverage", "lossy"), None),
             "entries.coverage.lossy"),
            ("lossy int", set_value(("coverage", "lossy"), 0),
             "entries.coverage.lossy"),
            ("reason remove", remove(("coverage", "reason")),
             "entries.coverage.reason"),
            ("reason loss", set_value(("coverage", "reason"), "loss"),
             "entries.coverage.reason"),
            ("reason use_before_admission",
             set_value(("coverage", "reason"), "use_before_admission"),
             "entries.coverage.reason"),
            ("detail remove", remove(("coverage", "detail")),
             "entries.coverage.detail"),
            ("detail exit",
             set_value(("coverage", "detail"), "the PID target exited"),
             "entries.coverage.detail"),
            ("coverage extra key",
             set_value(("coverage", "bogus"), 1),
             "entries.coverage.bogus"),
        ]
        self.assertEqual(len(cases), 64)
        for name, mutate, expected in cases:
            with self.subTest(name=name):
                entries = copy.deepcopy(clean)
                mutate(entries)
                measured, count, reason = self.gate6.child_usage(
                    exact_shape_doc(entries), LIVE_EXACT_PID, "row",
                    post_stop=True)
                self.assertFalse(measured, name)
                self.assertIsNone(count, name)
                self.assertEqual(reason, expected, name)

    def test_exact_shape_structural_reasons(self):
        # The exact shape includes post-stop and one edge; folds, gaps
        # and absent children carry no edge object, so the typed reason
        # names the structural mismatch instead of a key.
        clean = live_exact_entries()
        measured, count, reason = self.gate6.child_usage(
            exact_shape_doc(clean), LIVE_EXACT_PID, "row", post_stop=False)
        self.assertFalse(measured)
        self.assertIsNone(count)
        self.assertEqual(reason, "post_stop")
        two = exact_shape_doc(clean)
        two["edges"].append(copy.deepcopy(two["edges"][0]))
        measured, count, reason = self.gate6.child_usage(
            two, LIVE_EXACT_PID, "row", post_stop=True)
        self.assertFalse(measured)
        self.assertIsNone(count)
        self.assertEqual(reason, "edges")
        for tier, expected in (
            ("folded", "tier:folded"),
            ("gap", "tier:gap"),
            ("absent", "tier:absent"),
        ):
            with self.subTest(tier=tier):
                measured, count, reason = self.gate6.child_usage(
                    exact_shape_doc(clean), LIVE_EXACT_PID, tier,
                    post_stop=True)
                self.assertFalse(measured)
                self.assertIsNone(count)
                self.assertEqual(reason, expected)

    def test_admission_unmeasured_reasons_name_first_key(self):
        # The gate carries the first-mismatching-key reason per
        # unmeasured side, so a refusal names the incoherent field.
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48, lossy=True)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        reasons = extra["unmeasured_reasons"]
        self.assertEqual(len(reasons), 10)
        self.assertIsNone(reasons[0]["old"])
        self.assertEqual(reasons[0]["new"], "entries.coverage.lossy")

    def _validated_pair(self, tmp, old_kwargs=None, new_kwargs=None):
        old_kwargs = old_kwargs or {}
        new_kwargs = new_kwargs or {}
        old_dir = write_ledger_dir(Path(tmp) / "old", **old_kwargs)
        new_dir = write_ledger_dir(Path(tmp) / "new", **new_kwargs)
        old_ok, old_payload, old_detail = self.gate6.validate_ledger(
            old_dir, "old")
        new_ok, new_payload, new_detail = self.gate6.validate_ledger(
            new_dir, "new")
        self.assertTrue(old_ok, old_detail)
        self.assertTrue(new_ok, new_detail)
        return old_payload, new_payload

    def _parity(self, old, new, old_payload, new_payload,
                post_stop=True):
        return self.gate6.admission_parity(
            old, new, old_payload, new_payload, post_stop=post_stop)

    def test_admission_baseline_unmeasured_notes_not_failure(self):
        old = ledgered_doc(measured=False)
        pids = [4242 + i for i in range(10)]
        new = ledgered_doc(n_rows=5, gap_pids=tuple(pids[5:]))
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        notes = extra["baseline_unmeasured"]
        self.assertEqual(len(notes), 10)
        self.assertIn("row", notes[0])
        self.assertIn("gap", notes[5])

    def test_admission_regression_of_one_child_refuses(self):
        old = ledgered_doc()
        new = ledgered_doc(n_rows=9)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertIn("#9", detail)
        self.assertIn("lost", detail)

    def test_admission_row_lossy_is_unmeasured(self):
        # A lossy positive count stays 'observed' (producer rule) but
        # is a lower bound, never exact: equal hollow totals still
        # regress.
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48, lossy=True)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertEqual(extra["both_measured"], [])

    def test_admission_row_saturated_is_unmeasured(self):
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48, saturated=True)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)

    def test_admission_row_unknown_state_is_unmeasured(self):
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48, coverage_state="unknown")
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)

    def test_admission_non_post_stop_notes_not_compares(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                ledgered_doc(), ledgered_doc(),
                old_payload, new_payload, post_stop=False)
        self.assertTrue(ok, detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 10)
        self.assertEqual(extra["both_measured"], [])

    def test_admission_row_count_untyped_is_unmeasured(self):
        for count in (True, "48", None, 3.5):
            with self.subTest(count=count):
                old = ledgered_doc(edge_count=48)
                new = ledgered_doc(edge_count=count)
                with tempfile.TemporaryDirectory() as tmp:
                    old_payload, new_payload = self._validated_pair(tmp)
                    ok, detail, _ = self._parity(
                        old, new, old_payload, new_payload)
                self.assertFalse(ok)
                self.assertIn("regression", detail)

    def test_admission_row_count_zero_is_unmeasured(self):
        # Counted state with a zero count contradicts the contract
        # (counted rows have count >= 1): inconsistent, unmeasured.
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=0)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        zero = ledgered_doc(edge_count=0)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                zero, ledgered_doc(edge_count=0),
                old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 10)

    def test_admission_multi_edge_is_unmeasured(self):
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48)
        extra = copy.deepcopy(new["edges"][0])
        new["edges"].append(extra)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertIn("#0", detail)

    def test_admission_corrupt_entries_is_unmeasured(self):
        for entries in (None, "x", {"observation": "observed"},
                        {"observation": "observed", "coverage": "x",
                         "count": 48, "saturated": False}):
            with self.subTest(entries=entries):
                old = ledgered_doc(edge_count=48)
                new = ledgered_doc(edge_count=48)
                new["edges"][0]["entries"] = entries
                with tempfile.TemporaryDirectory() as tmp:
                    old_payload, new_payload = self._validated_pair(tmp)
                    ok, detail, _ = self._parity(
                        old, new, old_payload, new_payload)
                self.assertFalse(ok)
                self.assertIn("regression", detail)

    def test_admission_mixed_edge_is_unmeasured(self):
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48)
        extra = copy.deepcopy(new["edges"][0])
        extra["entries"]["observation"] = (
            "unknown (usage observation unavailable)")
        new["edges"].append(extra)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)

    def test_admission_row_usage_unknown_refuses(self):
        # The new rows carry a hollow count (99) with unknown
        # observation: it must never be compared, so losing the old
        # measured count is a regression.
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(measured=False, edge_count=99)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertNotIn("99", detail)

    def test_admission_folded_unmeasured_is_regression(self):
        old = ledgered_doc()
        new = ledgered_doc(
            n_rows=0, folded_pids=tuple(4242 + i for i in range(10)),
            departed_measured=False)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertIn("folded-unmeasured", detail)
        self.assertEqual(
            extra["folded_unmeasured"], {"old": 0, "new": 10})

    def _folded_new(self, coverage):
        new = ledgered_doc(
            n_rows=0, folded_pids=tuple(4242 + i for i in range(10)))
        new["modules"][0]["departed_use"]["entries"]["coverage"] = coverage
        return new

    def test_admission_folded_witnessed_is_regression(self):
        # Witnessed means seen but nothing counts it (contract); a
        # witnessed-only aggregate never measures a folded child.
        old = ledgered_doc()
        new = self._folded_new(
            {"counted": 0, "witnessed": 1, "watched_no_use": 0})
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)

    def test_admission_folded_counted_is_regression(self):
        # One shared counted aggregate proves nothing per child: ten
        # old per-child counts against zero new per-child counts is a
        # regression even with 480 calls in the aggregate.
        old = ledgered_doc()
        new = self._folded_new(
            {"counted": 10, "witnessed": 0, "watched_no_use": 0})
        new["modules"][0]["departed_use"]["entries"]["count"] = 480
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertEqual(extra["both_measured"], [])
        self.assertEqual(
            extra["folded_unmeasured"], {"old": 0, "new": 10})

    def test_admission_folded_mixed_is_regression(self):
        old = ledgered_doc()
        new = self._folded_new(
            {"counted": 2, "witnessed": 0, "watched_no_use": 0,
             "unknown": {"use_before_admission": 8}})
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(
                old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)

    def test_admission_folded_old_blind_notes(self):
        # Aggregate content is irrelevant in every direction: with an
        # unmeasured old baseline, folded new children note and pass
        # even under a counted aggregate.
        pids = [4242 + i for i in range(10)]
        old = ledgered_doc(n_rows=0, gap_pids=tuple(pids))
        new = self._folded_new(
            {"counted": 10, "witnessed": 0, "watched_no_use": 0})
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 10)
        self.assertEqual(
            extra["folded_unmeasured"], {"old": 0, "new": 10})

    def test_admission_gap_losing_old_count_is_regression(self):
        pids = [4242 + i for i in range(10)]
        old = ledgered_doc()
        new = ledgered_doc(n_rows=9, gap_pids=tuple(pids[9:]))
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("regression", detail)
        self.assertIn("#9", detail)

    def test_admission_new_absent_old_unknown_fails_unaccounted(self):
        old = ledgered_doc(n_rows=9)
        new = ledgered_doc(n_rows=9)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("new unaccounted", detail)
        self.assertIn("#9", detail)
        self.assertNotIn("regression", detail)

    def test_admission_count_dip_compensated_passes(self):
        # Counts compare at the both-measured total, not per child: a
        # one-call dip on c1 compensated on c2 is jitter, not regress.
        old = ledgered_doc(edge_count=48)
        new = ledgered_doc(edge_count=48)
        new["edges"][1]["entries"]["count"] = 47
        new["edges"][2]["entries"]["count"] = 49
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertEqual(extra["entry_totals"], {"old": 480, "new": 480})
        self.assertIn("both-measured", detail)

    def test_admission_vacuous_entries_passes_with_note(self):
        pids = [4242 + i for i in range(10)]
        old = ledgered_doc(n_rows=0, gap_pids=tuple(pids))
        new = ledgered_doc()
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertIn("no both-measured children", detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 10)

    def test_admission_before_admission_sets_must_match(self):
        old = ledgered_doc()
        new = ledgered_doc()
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(
                tmp, old_kwargs={"birth_offset": 1.0})
            ok, detail, _ = self._parity(old, new, old_payload, new_payload)
        self.assertFalse(ok)
        self.assertIn("before-admission", detail)

    def test_admission_before_admission_gap_pair_passes(self):
        pids = [4242 + i for i in range(10)]
        old = ledgered_doc(n_rows=5, gap_pids=tuple(pids[5:]))
        new = ledgered_doc(n_rows=5, gap_pids=tuple(pids[5:]))
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = write_ledger_dir(Path(tmp) / "old")
            new_dir = write_ledger_dir(Path(tmp) / "new")
            for ledger in (old_dir, new_dir):
                for i in range(5, 10):
                    record = json.loads(
                        (ledger / f"child-{i:02d}.json").read_text())
                    record["start_mono"] = 1001.0 + i * 0.1
                    (ledger / f"child-{i:02d}.json").write_text(
                        json.dumps(record))
            old_ok, old_payload, _ = self.gate6.validate_ledger(
                old_dir, "old")
            new_ok, new_payload, _ = self.gate6.validate_ledger(
                new_dir, "new")
            self.assertTrue(old_ok)
            self.assertTrue(new_ok)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 5)

    def test_admission_parity_ledgered_close_passes(self):
        # Mixed tiers pass only with an unmeasured old baseline under
        # the folds and gaps; folds are unmeasured even though the
        # departed aggregate is counted.
        pids = [4242 + i for i in range(10)]
        old = ledgered_doc()
        for edge in old["edges"][6:]:
            edge["entries"]["observation"] = (
                "unknown (usage observation unavailable)")
        new = ledgered_doc(
            n_rows=6, folded_pids=tuple(pids[6:8]),
            gap_pids=tuple(pids[8:]), edge_count=96)
        with tempfile.TemporaryDirectory() as tmp:
            old_payload, new_payload = self._validated_pair(tmp)
            ok, detail, extra = self._parity(
                old, new, old_payload, new_payload)
        self.assertTrue(ok, detail)
        self.assertEqual(len(extra["baseline_unmeasured"]), 4)
        self.assertEqual(
            extra["folded_unmeasured"], {"old": 0, "new": 2})


class UpgradeGate6ActivationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate6 = load_gate6()
        cls.harness = UpgradeGate6Harness(cls.gate6)

    def assert_gate_failure(self, check_name, **kwargs):
        code, result = self.harness.execute(**kwargs)
        self.assertEqual(code, 1)
        self.assertIn(check_name, result["checks"])
        self.assertIs(result["checks"][check_name]["pass"], False)
        self.assertEqual(result["fail_reason"].split(":", 1)[0], check_name)
        return result

    def test_run_gate_positive_synthetic_typed_flow_is_exact(self):
        code, result = self.harness.execute()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["fail_reason"], "")
        self.assertEqual(
            set(result["checks"]),
            {
                "inputs_present",
                "reports_generated",
                "inventory_reports_typed",
                "ledgers_typed",
                "admission_parity",
                "usage_totals",
                "cbom_reads_old",
                "cbom_old_typed",
                "diff_old_old_zero",
                "diff_old_new",
                "diff_typed",
                "diff_churn_lifecycle",
                "b1_schemas",
                "b1_vocabularies",
                "b1_vocab_removed",
                "b1_no_removed",
                "b1_all_present",
                "b1_exact",
                "b1_old_absent",
                "b2_old_absent",
                "b2_new_present",
                "b2_reader_accepts",
                "b3_then_exact",
                "b3_exact",
                "b3_fixture_old_shape",
                "b3_old_schema_passes",
                "b3_old_against_head_expected_failure",
                "b3_coupling_enforced",
                "b3_reader_accepts_old",
            },
        )
        self.assertTrue(all(row["pass"] for row in result["checks"].values()))

    def test_run_gate_activation_negative_controls(self):
        missing_b1 = self.harness.good_new_doc()
        del missing_b1["budgets"]["edges"]["folded"]
        # Structural-unexpected is unreachable past strict validation
        # (the strict schema closes every node), so the b1_exact control
        # fires through a forged reason label on a map the schema leaves
        # open: strict passes it, the vocabulary refuses it.
        unexpected = self.harness.good_new_doc()
        unexpected["modules"][0]["departed_use"]["semantics"]["labels"] = {
            "zzz_new": 1
        }
        # b1_no_removed now fires only on schema-withdrawn paths and
        # unknown reason labels (occurrence omission passes by ruling),
        # so the control forges a label the schema leaves open: strict
        # passes it, the unknown-leaf rule refuses it.
        forged_old = self.harness.good_old_doc()
        forged_unbound = self._unbound_use_section(entries=5)
        forged_unbound["reasons"] = {"bogus_label_xyz": 1}
        forged_old["modules"][0]["unbound_use"] = forged_unbound
        forged_new = self.harness.good_new_doc()
        for edge in forged_new["edges"]:
            edge["entries"]["count"] = 49
        old_departed = self.harness.good_old_doc()
        old_departed["modules"][0]["departed_use"] = None
        # Known-bad control: v0.7.1 accounts all ten ledger children while
        # the regressed build's report keeps one row; both sides ran the
        # same workload, so both ledgers carry the same ten pids.
        good_pids = [
            row["pid"] for row in self.harness.good_old_doc()["callers"]
        ]
        thin_admission_new = self.harness.good_new_doc()
        del thin_admission_new["callers"][1:]
        del thin_admission_new["edges"][1:]
        thin_admission_ledger = {"pids": list(good_pids)}

        def then_required_again(old, new):
            required = new["allOf"][0]["then"]["properties"]["evidence"]["required"]
            required.append("member_stop_attached")
            return old, new

        def full_required_again(old, new):
            required = new["properties"]["evidence"]["required"]
            required.append("coverage_retired_slots")
            return old, new

        scenarios = [
            ("admission_parity", {"new_doc": thin_admission_new,
                                  "new_ledger_spec": thin_admission_ledger}),
            ("ledgers_typed", {"old_ledger_spec": {"absent": True}}),
            ("ledgers_typed", {"new_ledger_spec": dict(
                thin_admission_ledger, crashed=(2,))}),
            ("inputs_present", {"missing_old_binary": True}),
            ("reports_generated", {"generate_error": "injected generation failure"}),
            ("reports_generated", {"module_present": False}),
            ("inventory_reports_typed", {"old_doc": {"schema": "p11scope/inventory/v1"}}),
            ("inventory_reports_typed", {"new_doc": {"schema": "p11scope/inventory/v1"}}),
            ("cbom_reads_old", {"fault": "cbom-old-rc"}),
            ("cbom_old_typed", {"fault": "cbom-old-bad-format"}),
            ("cbom_old_typed", {"fault": "cbom-old-sparse"}),
            ("diff_old_old_zero", {"fault": "diff-zero-wrong-schema"}),
            ("diff_old_old_zero", {"fault": "diff-zero-sparse"}),
            ("diff_old_new", {"fault": "diff-old-new-rc"}),
            ("diff_typed", {"fault": "diff-new-wrong-schema"}),
            ("diff_typed", {"fault": "diff-new-sparse"}),
            ("diff_churn_lifecycle", {"fault": "diff-new-lifecycle"}),
            ("inventory_reports_typed", {"bad_schema_path": True}),
            ("b1_no_removed", {"old_doc": forged_old,
                                  "new_doc": forged_new}),
            ("b1_all_present", {"new_doc": missing_b1}),
            ("b1_exact", {"new_doc": unexpected}),
            ("b1_old_absent", {"old_doc": old_departed}),
            ("b2_old_absent", {"object_old_live": True}),
            ("b2_new_present", {"object_new_live": False}),
            ("b2_reader_accepts", {"fault": "b2-wrong-render"}),
            ("b2_reader_accepts", {"fault": "b2-sparse-cbom"}),
            ("b3_then_exact", {"profile_schema_mutator": then_required_again}),
            ("b3_exact", {"profile_schema_mutator": full_required_again}),
            ("b3_fixture_old_shape", {"profile_fixture_shape_valid": False}),
            ("b3_reader_accepts_old", {"fault": "b3-wrong-render"}),
            ("b3_reader_accepts_old", {"fault": "b3-sparse-cbom"}),
        ]
        for check_name, kwargs in scenarios:
            with self.subTest(check=check_name):
                self.assert_gate_failure(check_name, **kwargs)

    def test_run_gate_admission_notes_recorded(self):
        code, result = self.harness.execute()
        self.assertEqual(code, 0)
        admission = result["notes"].get("admission")
        self.assertIsNotNone(admission)
        self.assertEqual(admission["baseline_unmeasured"], [])
        self.assertEqual(
            admission["folded_unmeasured"], {"old": 0, "new": 0})
        self.assertEqual(len(admission["both_measured"]), 10)

    def test_candidate_schema_narrowing_flips_verdict(self):
        # Anti-snapshot: the SAME new-era doc passes with the full
        # delivered schema and fails with a narrowed delivered schema
        # (one declared key removed), so the gate reads the run input,
        # never a baked-in copy.
        new_doc = self.harness.good_new_doc()
        new_doc["budgets"].setdefault("native_departed", {})[
            "pair_fold_memory_overflow"] = 0
        full = json.loads(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_text())
        narrowed = copy.deepcopy(full)
        del narrowed["properties"]["budgets"]["properties"][
            "native_departed"]["properties"]["pair_fold_memory_overflow"]
        with tempfile.TemporaryDirectory() as tmp:
            full_path = Path(tmp) / "full.json"
            full_path.write_text(json.dumps(full))
            narrow_path = Path(tmp) / "narrow.json"
            narrow_path.write_text(json.dumps(narrowed))
            code, _ = self.harness.execute(
                new_doc=new_doc, new_inventory_schema=full_path)
            self.assertEqual(code, 0)
            result = self.assert_gate_failure(
                "inventory_reports_typed", new_doc=new_doc,
                new_inventory_schema=narrow_path)
        self.assertIn(
            "pair_fold_memory_overflow",
            result["checks"]["inventory_reports_typed"]["detail"])

    def test_b1_schemas_detail_records_delivered_schema(self):
        # B1 reads the delivered run input: the check records its path
        # and sha256, so the run shows which schema qualified it.
        code, result = self.harness.execute()
        self.assertEqual(code, 0)
        detail = result["checks"]["b1_schemas"]["detail"]
        self.assertIn("docs/schema/inventory-v1.schema.json", detail)
        want = hashlib.sha256(
            (ROOT / "docs/schema/inventory-v1.schema.json").read_bytes()
        ).hexdigest()
        self.assertIn(want, detail)

    def test_missing_inventory_schema_input_refuses_typed(self):
        # No schema input, no validation: a missing delivered schema
        # refuses at first use with a typed reason, never a pass.
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.json"
            result = self.assert_gate_failure(
                "inventory_reports_typed", new_inventory_schema=missing)
        self.assertIn(
            "schema",
            result["checks"]["inventory_reports_typed"]["detail"])

    def test_b3_accepted_optional_coupled_passes(self):
        # Ruling: the optional+dependentRequired profile contract is
        # accepted. Reshape the new double to it (four out of required,
        # exact 4-way coupling in) and the full gate passes.
        def accept_shape(old, new):
            four = [
                "coverage_retired_slots",
                "pid_descendant_gaps_admitted",
                "member_stop_attached",
                "member_stop_unattached",
            ]
            for required in (
                new["properties"]["evidence"]["required"],
                new["allOf"][0]["then"]["properties"]["evidence"]["required"],
            ):
                for field in four:
                    if field in required:
                        required.remove(field)
            new["allOf"][0]["then"]["properties"]["evidence"][
                "dependentRequired"
            ] = {
                field: [other for other in four if other != field]
                for field in four
            }
            return old, new

        code, result = self.harness.execute(
            profile_schema_mutator=accept_shape)
        self.assertEqual(code, 0, result["fail_reason"])
        self.assertEqual(result["status"], "pass")

    def test_b3_required_again_schema_fails(self):
        # Killing test: a candidate schema that makes B3 required again
        # must fail the accepted-shape checks.
        def required_again(old, new):
            # One field back into then.required: a no-op while the
            # doubles mirror the required shape (gate passes, assert
            # fails), a delta violation once they mirror the accepted
            # shape (gate fails as ordered).
            required = new["allOf"][0]["then"]["properties"]["evidence"][
                "required"]
            if "member_stop_attached" not in required:
                required.append("member_stop_attached")
            return old, new

        self.assert_gate_failure(
            "b3_then_exact", profile_schema_mutator=required_again)

    def test_b3_coupling_dropped_fails(self):
        # Optional but uncoupled is not the accepted shape: without the
        # dependentRequired rule the then-shape check must fail.
        def coupling_dropped(old, new):
            new["allOf"][0]["then"]["properties"]["evidence"].pop(
                "dependentRequired", None)
            return old, new

        self.assert_gate_failure(
            "b3_then_exact",
            profile_schema_mutator=coupling_dropped)

    def test_b3_coupling_never_fires_fails(self):
        # A coupling rule the fixture never triggers is dead: break the
        # lane-gate `if` (coupling map itself intact, so the then-shape
        # passes) and the enforcement leg must fail on the passing
        # singles.
        def gate_broken(old, new):
            new["allOf"][0]["if"]["properties"]["lane"]["const"] = "other"
            return old, new

        self.assert_gate_failure(
            "b3_coupling_enforced",
            profile_schema_mutator=gate_broken)

    def test_b3_full_required_again_fails(self):
        # Full-set direction: one field back into full evidence.required
        # fails the exact-delta check (then-shape passes first).
        def full_required_again(old, new):
            required = new["properties"]["evidence"]["required"]
            required.append("coverage_retired_slots")
            return old, new

        self.assert_gate_failure(
            "b3_exact", profile_schema_mutator=full_required_again)

    def test_b3_inverse_rejects_old(self):
        # The inverse refuses when the old artifact genuinely rejects
        # under the candidate schema (here: a const the fixture breaks;
        # required shape untouched so the delta checks pass first).
        def const_breaking(old, new):
            new["properties"]["evidence"]["properties"] = {
                "completeness": {"const": "OTHER"}
            }
            return old, new

        self.assert_gate_failure(
            "b3_old_against_head_expected_failure",
            profile_schema_mutator=const_breaking)

    def test_b3_gate_names_the_four_fields(self):
        # The gate names the four coupled fields explicitly.
        self.assertEqual(
            set(self.gate6.B3_COUPLED_FIELDS),
            {
                "coverage_retired_slots",
                "pid_descendant_gaps_admitted",
                "member_stop_attached",
                "member_stop_unattached",
            })
        self.assertTrue(
            set(self.gate6.B3_FIELDS) < set(self.gate6.B3_COUPLED_FIELDS))

    def test_lifecycle_accepts_sided_name_from_schema(self):
        # Lifecycle rows with a sided pre_fold limitation pass: the
        # accepted names come from the delivered diff schema, never
        # from a literal in the gate.
        code, result = self.harness.execute(
            fault="diff-new-lifecycle-prefold")
        self.assertEqual(code, 0, result["fail_reason"])

    def test_lifecycle_missing_sided_name_fails(self):
        # Killing test: a delivered diff schema with a sided name
        # removed refuses a diff that carries it.
        schema = json.loads(
            (ROOT / "docs/schema/inventory-diff-v1.schema.json").read_text())
        enum = schema["properties"]["limitations"]["items"]["enum"]
        enum.remove("pre_fold_before")
        with tempfile.TemporaryDirectory() as tmp:
            narrowed = Path(tmp) / "narrow-diff.json"
            narrowed.write_text(json.dumps(schema))
            self.assert_gate_failure(
                "diff_typed", fault="diff-new-lifecycle-prefold",
                new_diff_schema=narrowed)

    def _unbound_use_section(self, entries=82):
        # Real-shaped unbound_use (fix18 r1 old report): valid under
        # the shipped schema; reasons use a both-era vocab label.
        return {
            "entries": entries,
            "executables": [{
                "calls_at_least": 7,
                "dev": {"major": 0, "minor": 37},
                "exe": "/work/churn-child-python",
                "first_call_ns": 326434902078187,
                "identity_ambiguous": False,
                "identity_candidates": ["/work/churn-child-python"],
                "ino": 5563006,
                "pid_host": 3789859,
                "resolution": "proc_alive",
            }],
            "first_ns": 326434902078187,
            "images": 1,
            "images_saturated": False,
            "pids": [{"first_call_ns": 326434902078187,
                      "pid_host": 3789859}],
            "pids_dropped": 0,
            "reasons": {"no_live_caller": 1},
            "rows": 1,
        }

    def test_occurrence_omission_with_held_totals_passes(self):
        # Ruling: old-only occurrence content the schema still allows
        # is not removal. Old carries unbound_use(82), new omits it
        # but holds totals (600 >= 562): the full gate passes and both
        # totals are recorded.
        old_doc = self.harness.good_old_doc()
        old_doc["modules"][0]["unbound_use"] = (
            self._unbound_use_section())
        new_doc = self.harness.good_new_doc()
        for edge in new_doc["edges"]:
            edge["entries"]["count"] = 60
        code, result = self.harness.execute(
            old_doc=old_doc, new_doc=new_doc)
        self.assertEqual(code, 0, result["fail_reason"])
        self.assertEqual(
            result["notes"]["usage_totals"],
            {"old": {"attributed": 480, "departed": 0, "unbound": 82,
                     "total": 562},
             "new": {"attributed": 600, "departed": 0, "unbound": 0,
                     "total": 600}})

    def test_usage_totals_shortfall_fails_by_name(self):
        # The attribution-aware loss tripwire: new total below old
        # total fails usage_totals with both totals recorded.
        # Admission stays blind-pass (old rows unknown) so the
        # tripwire, not admission, fires.
        old_doc = self.harness.good_old_doc()
        for edge in old_doc["edges"]:
            edge["entries"]["observation"] = (
                "unknown (usage observation unavailable)")
        new_doc = self.harness.good_new_doc()
        for edge in new_doc["edges"]:
            edge["entries"]["count"] = 1
        result = self.assert_gate_failure(
            "usage_totals", old_doc=old_doc, new_doc=new_doc)
        detail = result["checks"]["usage_totals"]["detail"]
        self.assertIn("old_total=480", detail)
        self.assertIn("new_total=10", detail)
        self.assertEqual(
            result["notes"]["usage_totals"],
            {"old": {"attributed": 480, "departed": 0, "unbound": 0,
                     "total": 480},
             "new": {"attributed": 10, "departed": 0, "unbound": 0,
                     "total": 10}})

    def test_run_gate_reads_schema_dirs_unmocked(self):
        # End-to-end wiring: with the schema-loader mocks off, run_gate
        # reads the delivered era dirs and the positive flow passes
        # (B2/B3 legs consume real files, git-less). The run records
        # every schema input with its digest.
        code, result = self.harness.execute(real_schema_dirs=True)
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "pass")
        inputs = result["notes"]["schema_inputs"]
        shipped = ROOT / "docs/schema/inventory-v1.schema.json"
        self.assertEqual(
            inputs["new_inventory_schema"]["path"], str(shipped))
        self.assertEqual(
            inputs["new_inventory_schema"]["sha256"],
            hashlib.sha256(shipped.read_bytes()).hexdigest())
        era_names = {
            "observed-profile-v3.schema.json",
            "inventory-v1-object-observations.schema.json",
            "inventory-v1-object-observations-v2.schema.json",
            "inventory-v1-object-observations-v3.schema.json",
            "inventory-v1-object-observations-v4.schema.json",
            "inventory-v1-object-observations-v5.schema.json",
        }
        self.assertEqual(
            set(inputs["old_schema_dir"]["files"]), era_names)
        self.assertEqual(
            set(inputs["new_schema_dir"]["files"]), era_names)

    def test_run_gate_b1_vocab_removed_fires(self):
        prefix = "modules[0].unbound_use.reasons"
        vocabs = ({"v071": {prefix: ["gone"]}, "v072": {prefix: []}}, "")
        with mock.patch.object(self.gate6, "load_reason_vocabularies",
                               return_value=vocabs):
            code, result = self.harness.execute()
        self.assertEqual(code, 1)
        self.assertIn("b1_vocab_removed", result["checks"])
        self.assertIs(result["checks"]["b1_vocab_removed"]["pass"], False)
        self.assertEqual(result["fail_reason"].split(":", 1)[0], "b1_vocab_removed")
        self.assertIn("gone", result["fail_reason"])

    def test_diff_zero_failure_detail_uses_actual_schema(self):
        result = self.assert_gate_failure(
            "diff_old_old_zero", fault="diff-zero-wrong-schema"
        )
        self.assertIn(
            "diff schema: $.schema: value 'other' is not const 'p11scope/inventory-diff/v1'",
            result["checks"]["diff_old_old_zero"]["detail"],
        )

    def test_verify_artifact_pin_match_mismatch_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "artifact.bin"
            path.write_bytes(b"bytes")
            self.assertEqual(
                self.gate6.verify_artifact_pin("v071-profile-fixture", path),
                "refused: artifact 'v071-profile-fixture' sha256 mismatch: got "
                "277089d91c0bdf4f2e6862ba7e4a07605119431f5d13f726dd352b06f1b206a9, "
                "want 50d3c8276231131cffb339508007d943663e112d48c48e974b0944adc0db6766",
            )
            self.assertEqual(
                self.gate6.verify_artifact_pin(
                    "v071-profile-fixture", self.gate6.PROFILE_FIXTURE
                ),
                "",
            )
            self.assertIn(
                "refused: artifact pin 'no-such-entry' unavailable",
                self.gate6.verify_artifact_pin("no-such-entry", path),
            )
            self.assertIn(
                "refused: artifact 'v071-profile-fixture' unreadable",
                self.gate6.verify_artifact_pin(
                    "v071-profile-fixture", Path(tmp) / "absent.bin"
                ),
            )

    def test_inputs_present_refuses_tampered_fixture(self):
        result = self.assert_gate_failure(
            "inputs_present", verify_pins=True, tamper_fixture=True
        )
        detail = result["checks"]["inputs_present"]["detail"]
        self.assertIn("refused: artifact 'v071-profile-fixture' sha256 mismatch", detail)
        self.assertIn("refused: artifact 'v071-observer-binary' sha256 mismatch", detail)

    def test_inputs_present_refuses_unpinned_binary(self):
        result = self.assert_gate_failure("inputs_present", verify_pins=True)
        detail = result["checks"]["inputs_present"]["detail"]
        self.assertIn("refused: artifact 'v071-observer-binary' sha256 mismatch", detail)
        self.assertNotIn("v071-profile-fixture", detail)

    def test_v071_profile_fixture_is_real_old_shaped_and_substantive(self):
        path = ROOT / "tests/fixtures/upgrade/v071-observed-profile.json"
        document = json.loads(path.read_text())
        self.assertEqual(document["schema"], "p11scope/observed-profile/v3")
        self.assertEqual(document["lane"], "profile")
        for key in ("mode", "privacy_mode", "scope", "ring_bytes", "drain_interval_ms", "modules"):
            self.assertIn(key, document["capture"])
        self.assertEqual(document["capture"]["mode"], "profile")
        self.assertGreater(len(document["capture"]["modules"]), 0)
        self.assertGreater(len(document["functions"]), 0)
        self.assertGreater(len(document["mechanisms"]), 0)
        self.assertEqual(document["mechanisms"][0]["name"], "CKM_SHA256")
        self.assertEqual(document["evidence"]["completeness"], "COMPLETE")
        for key in (
            "pid_descendant_gaps_admitted",
            "member_stop_attached",
            "member_stop_unattached",
            "coverage_retired_slots",
        ):
            self.assertNotIn(key, document["evidence"])
        self.assertEqual(
            self.gate6.profile_window(document),
            "2026-11-26T10:46:44Z..2026-11-26T10:46:54Z (capture wall clock)",
        )

    def test_profile_fixture_flow_requires_substantive_typed_conversion(self):
        validation = self.gate6.artifact_validation
        profile = {
            "schema": "p11scope/observed-profile/v3",
            "capture": {
                "start": "2026-11-25T11:14:57Z",
                "end": "2026-11-25T11:15:00Z",
                "modules": [{"path": "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"}],
            },
            "evidence": {"completeness": "COMPLETE"},
            "mechanisms": [{"mechanism": 592, "name": "CKM_SHA256"}],
        }
        properties = {
            "p11scope:source_schema": "p11scope/observed-profile/v3",
            "p11scope:window": "2026-11-25T11:14:57Z..2026-11-25T11:15:00Z (capture wall clock)",
            "p11scope:profile_note": (
                "profile input: mechanisms are capture-global, without caller, "
                "usage-edge or key linkage"
            ),
            "p11scope:completeness": "COMPLETE",
            "p11scope:providers": "1",
            "p11scope:algorithms": "1",
            "p11scope:applications": "0",
            "p11scope:keys": "0",
            "p11scope:object_observations": "absent",
            "p11scope:established_source_query": "0",
            "p11scope:established_source_creation_success": "0",
            "p11scope:established_source_unrecorded": "0",
            "p11scope:callers_unknown_exe": "0",
            "p11scope:mechanisms_unnamed": "1",
            "p11scope:mechanisms_unknown_primitive": "1",
            "p11scope:keys_unknown_size": "0",
            "p11scope:keys_unknown_type": "0",
        }
        document = UpgradeGate6Harness.cbom(properties)
        self.assertEqual(validation.cbom_profile_errors(document, profile), [])
        for name in (
            "p11scope:providers",
            "p11scope:algorithms",
            "p11scope:completeness",
            "p11scope:window",
            "p11scope:profile_note",
        ):
            with self.subTest(name=name):
                changed = copy.deepcopy(document)
                for prop in changed["metadata"]["properties"]:
                    if prop["name"] == name:
                        prop["value"] = "wrong"
                self.assertTrue(validation.cbom_profile_errors(changed, profile))
        hollow = copy.deepcopy(document)
        hollow["components"] = []
        hollow["dependencies"] = []
        hollow_errors = validation.cbom_profile_errors(hollow, profile)
        self.assertIn(
            "cbom positive payload: fewer than one typed providers component", hollow_errors
        )
        self.assertIn(
            "cbom positive payload: fewer than one typed algorithms component", hollow_errors
        )
        bad_name = copy.deepcopy(document)
        bad_name["components"][0]["name"] = 123
        self.assertEqual(
            validation.cbom_profile_errors(bad_name, profile),
            ["cbom schema: $.components[0].name: is integer, expected string"],
        )
        bad_format = copy.deepcopy(document)
        bad_format["bomFormat"] = "SPDX"
        self.assertEqual(
            validation.cbom_profile_errors(bad_format, profile),
            ["refused: cbom bomFormat 'SPDX' is not 'CycloneDX'"],
        )
        bad_version = copy.deepcopy(document)
        bad_version["specVersion"] = "1.5"
        self.assertEqual(
            validation.cbom_profile_errors(bad_version, profile),
            ["refused: cbom specVersion '1.5' is not '1.6'"],
        )


class UpgradeTestPackageTests(unittest.TestCase):
    def test_test_build_variant_never_claims_official(self):
        package = load_package_release()
        variant = package.system_package_variant("full", test_build=True)
        self.assertIn("TEST build", variant)
        self.assertIn("not an official release", variant)
        self.assertNotIn("FULL official build", variant)
        description = package.system_package_description("full", "0.7.2", test_build=True)
        self.assertIn(variant, description)

    def test_built_test_deb_control_never_claims_official(self):
        package = load_package_release()
        with tempfile.TemporaryDirectory() as staging:
            deb_bytes = package.build_deb(
                Path(staging), b"observer", b"helper", {},
                "0.7.2", "full", 0, test_build=True)
            deb_path = Path(staging) / "test-build.deb"
            deb_path.write_bytes(deb_bytes)
            description = subprocess.run(
                ["dpkg-deb", "-f", str(deb_path), "Description"],
                check=True, capture_output=True, text=True,
                timeout=30,
            ).stdout
        self.assertIn("TEST build", description)
        self.assertNotIn("official build", description)

    # The upgrade-build CLI file-list parity case lives in
    # test_package_release.py, whose fixture notices satisfy the
    # real-repo recipe check the CLI shares with the official packager.


class UpgradeSchemaDeltaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate6 = load_gate6()

    def test_b1_vocabularies_are_fresh(self):
        # History-dependent (reads the v0.7.1 tag); lives here, outside the
        # sweep control set, with the other tag-comparison tests.
        committed = json.loads(self.gate6.VOCABULARIES_MANIFEST.read_text())
        fresh = load_vocab_generator().derive_reason_vocabularies()
        self.assertEqual(fresh, committed)

    def test_tag_v071_has_no_inventory_schema(self):
        # v0.7.1 shipped prose (.md) but no machine-readable inventory
        # schema, so the B1 schema comparison's v071 side is vacuous.
        # History-dependent: lives here, outside the sweep control set.
        with self.assertRaises(subprocess.CalledProcessError):
            self.git_show("v0.7.1", "docs/schema/inventory-v1.schema.json")

    def git_show(self, rev, path):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        out = subprocess.run(
            ["git", "show", f"{rev}:{path}"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            check=True,
        )
        return out.stdout

    def test_b2_live_joint_only_in_new_reason_enums(self):
        names = [
            "docs/schema/inventory-v1-object-observations.schema.json",
            *(f"docs/schema/inventory-v1-object-observations-{ver}.schema.json" for ver in ("v2", "v3", "v4", "v5")),
        ]
        self.assertEqual(len(names), 5)
        for name in names:
            with self.subTest(name=name):
                old = json.loads(self.git_show("v0.7.1", name))
                new = json.loads((ROOT / name).read_text())
                old_enum = old["properties"]["reason"]["enum"]
                new_enum = new["properties"]["reason"]["enum"]
                self.assertNotIn("live_joint_feed_absent", old_enum)
                self.assertIn("live_joint_feed_absent", new_enum)

    def test_b3_then_required_adds_nothing(self):
        # Plain-required delta is empty: the four v0.7.2 fields live in
        # then_coupling (all-or-none), pinned by the coupling tests.
        old = json.loads(
            self.git_show("v0.7.1", "docs/schema/observed-profile-v3.schema.json")
        )
        new = json.loads(
            (ROOT / "docs/schema/observed-profile-v3.schema.json").read_text()
        )
        added = self.gate6.then_required(new) - self.gate6.then_required(old)
        self.assertEqual(added, set())

    def test_b3_full_required_adds_nothing(self):
        # Plain-required delta is empty: the four v0.7.2 fields live in
        # then_coupling (all-or-none), pinned by the coupling tests.
        old = json.loads(
            self.git_show("v0.7.1", "docs/schema/observed-profile-v3.schema.json")
        )
        new = json.loads(
            (ROOT / "docs/schema/observed-profile-v3.schema.json").read_text()
        )
        added = self.gate6.required_evidence(new) - self.gate6.required_evidence(old)
        removed = self.gate6.required_evidence(old) - self.gate6.required_evidence(new)
        self.assertEqual(added, set())
        self.assertEqual(removed, set())

    def test_extract_era_schema_dir_matches_tag(self):
        # The delivery helper materializes the exact tag bytes for the
        # gate's delivered file set; byte-compared against git show.
        # History-dependent: lives here with the tag-comparison tests.
        script = ROOT / "scripts/extract-era-schema-dir.sh"
        names = [
            "observed-profile-v3.schema.json",
            "inventory-v1-object-observations.schema.json",
            "inventory-v1-object-observations-v2.schema.json",
            "inventory-v1-object-observations-v3.schema.json",
            "inventory-v1-object-observations-v4.schema.json",
            "inventory-v1-object-observations-v5.schema.json",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "v071"
            completed = subprocess.run(
                [str(script), "v0.7.1", str(out)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(
                sorted(path.name for path in out.iterdir()),
                sorted(names))
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual(
                        (out / name).read_bytes(),
                        self.git_show("v0.7.1", f"docs/schema/{name}"))
            bad = subprocess.run(
                [str(script), "no-such-rev-xyz", str(Path(tmp) / "bad")],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(bad.returncode, 0)


class UpgradeWorkloadLoopTests(unittest.TestCase):
    def test_child_repeats_digest_during_lifetime(self):
        workload = load_workload()
        inits = []

        class FakeLib:
            def C_GetSlotList(self, _present, slots, count):
                import ctypes

                if slots is None:
                    ctypes.cast(count, ctypes.POINTER(ctypes.c_ulong)).contents.value = 1
                else:
                    slots[0] = 7
                    ctypes.cast(count, ctypes.POINTER(ctypes.c_ulong)).contents.value = 1
                return 0

            def C_OpenSession(self, *args):
                del args
                return 0

            def C_DigestInit(self, *args):
                del args
                inits.append(1)
                return 0

            def C_Digest(self, *args):
                del args
                return 0

            def C_CloseSession(self, *args):
                del args
                return 0

            def C_Finalize(self, *args):
                del args
                return 0

        with (
            mock.patch.object(workload, "prepare_token"),
            mock.patch.object(workload, "open_provider", return_value=FakeLib()),
            mock.patch("time.sleep") as slept,
        ):
            self.assertEqual(workload.child("fake.so"), 0)
        self.assertEqual(len(inits), workload.CHILD_DIGESTS)
        self.assertGreaterEqual(workload.CHILD_DIGESTS, 2)
        self.assertEqual(
            [call.args for call in slept.call_args_list],
            [(workload.CHILD_DIGEST_INTERVAL_S,)] * workload.CHILD_DIGESTS,
        )

    def run_parent_with_fake_children(self, workload, ledger_dir,
                                      child_python, exit_codes):
        pids = iter(range(5000, 5000 + len(exit_codes)))
        spawned = []

        class FakePopen:
            def __init__(self, *args, **kwargs):
                del args, kwargs
                self.pid = next(pids)
                spawned.append(self.pid)
                self.returncode = exit_codes[len(spawned) - 1]

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                del timeout
                return self.returncode

        ticks = {"t": 0.0}

        def fake_monotonic():
            ticks["t"] += 0.5
            return ticks["t"]

        probe = types.SimpleNamespace(returncode=0, stderr="")
        with (
            mock.patch.object(workload, "prepare_token"),
            mock.patch.object(
                workload, "open_provider", return_value=mock.Mock()),
            mock.patch.object(workload, "digest_once"),
            mock.patch("subprocess.Popen", FakePopen),
            mock.patch("subprocess.run", return_value=probe),
            mock.patch("time.monotonic", side_effect=fake_monotonic),
            mock.patch("time.sleep"),
            mock.patch("shutil.copyfile"),
            mock.patch("os.chmod"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = workload.parent(
                "fake.so", 0.2, str(child_python), str(ledger_dir))
        return code, spawned

    def test_parent_emits_typed_ledger_for_all_children(self):
        workload = load_workload()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp) / "ledger"
            code, spawned = self.run_parent_with_fake_children(
                workload, ledger_dir, Path(tmp) / "child-python",
                [0] * workload.CHILD_COUNT)
            self.assertEqual(code, 0)
            self.assertEqual(len(spawned), workload.CHILD_COUNT)
            records = sorted(ledger_dir.glob("child-*.json"))
            self.assertEqual(len(records), workload.CHILD_COUNT)
            for index in range(workload.CHILD_COUNT):
                record = json.loads(
                    (ledger_dir / f"child-{index:02d}.json").read_text())
                self.assertEqual(record["ledger_version"], 1)
                self.assertEqual(record["index"], index)
                self.assertEqual(record["pid"], spawned[index])
                self.assertIsInstance(record["start_mono"], float)
                self.assertIsInstance(record["start_wall"], float)
                self.assertEqual(
                    record["digests_completed"], workload.CHILD_DIGESTS)
                self.assertEqual(
                    record["calls_per_digest"], workload.CALLS_PER_DIGEST)
                self.assertEqual(record["exit_code"], 0)
            final = json.loads((ledger_dir / "final.json").read_text())
            self.assertEqual(final["child_count"], workload.CHILD_COUNT)
            self.assertEqual(final["spawned"], workload.CHILD_COUNT)
            self.assertEqual(final["completed"], workload.CHILD_COUNT)
            self.assertEqual(
                final["children"], list(range(workload.CHILD_COUNT)))
            self.assertEqual(final["crashed"], [])
            self.assertEqual(final["workload_pid"], os.getpid())
            leftovers = list(ledger_dir.glob("*.tmp"))
            self.assertEqual(leftovers, [])
            self.assertFalse((ledger_dir / "attach.json").exists())

    def test_parent_ledger_records_crashed_child(self):
        workload = load_workload()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_dir = Path(tmp) / "ledger"
            code, spawned = self.run_parent_with_fake_children(
                workload, ledger_dir, Path(tmp) / "child-python",
                [0] * (workload.CHILD_COUNT - 1) + [1])
            self.assertEqual(code, 0)
            final = json.loads((ledger_dir / "final.json").read_text())
            self.assertEqual(final["spawned"], workload.CHILD_COUNT)
            self.assertEqual(final["completed"], workload.CHILD_COUNT - 1)
            last = workload.CHILD_COUNT - 1
            self.assertEqual(
                final["crashed"],
                [{"index": last, "pid": spawned[last], "exit_code": 1}])
            record = json.loads(
                (ledger_dir / f"child-{last:02d}.json").read_text())
            self.assertEqual(record["exit_code"], 1)
            self.assertIsNone(record["digests_completed"])


class UpgradeSweepControlTests(unittest.TestCase):
    def test_control_covers_pure_killers(self):
        sweep = load_sweep()
        self.assertIn("UpgradeGate6PureTests", sweep.CONTROL_TESTS)

    def test_control_covers_ledger_killers(self):
        sweep = load_sweep()
        self.assertIn("UpgradeGate6LedgerTests", sweep.CONTROL_TESTS)

    def test_control_test_count_parses(self):
        sweep = load_sweep()
        self.assertEqual(sweep.control_tests_ran("Ran 36 tests in 1s\nOK\n"), 36)
        self.assertEqual(sweep.control_tests_ran("nope"), 0)


if __name__ == "__main__":
    unittest.main()
