#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Container-cells oracle for scripts/docker-shared-layer-e2e.sh (D1), scripts/docker-copyup-changed-e2e.sh (D1-changed) and scripts/late-provider-negative.sh (N4).

Subcommands: copy-up (D1 shared-layer / copy-up), copy-up-changed
(D1-changed different-bytes copy-up), copy-up-midcapture
(D1-changed-midcapture: the patch lands during the running profile),
late-reported (N4 never-seen late provider), --self-test. Every check
ships a mutation this oracle refuses; see --self-test and
tests/python/test_container_cells_oracle.py.

D1: containers A and B of one image have their own path to the provider,
and it is one file for the kernel. The observer lists one module for both
and counts each call once. Then the file is written in B with the same
bytes, so B has a file of its own from then on. The processes that already
used the old file stay on the first module; a process of B that starts later
is on a second one. Every call is counted, at the right module. All this
needs the kernel's answer: with --identity-backend userspace the calls are not
assigned and each process has a gap that says so. No leg may lose an
identity. facts.log proves the copy (another inode in B's upper layer, same
sha256) and that B's mount stacks at least two lower layers. The profile of
B that runs across the copy keeps the calls of the old file and says that it
is incomplete, because the new file is not attached there. After a restart
of B it is counted exactly on its own module. The observer runs in the
initial PID namespace, so no pid_namespace cause is allowed.

D1-changed patches one unmapped provider byte inside B (the holder
image's patch-unmapped tool), so the copy-up changes both the inode
and the bytes.
The kernel leg attributes B-pre to the witness-proven lower module and
B2 to the upper module (the pair routes by proof under one maps key or
two); the userspace leg honestly gaps both joins (the negative); the
cgroup-B profile counts the stale ledger S on the pre_copy_up row and
the fresh ledger F on the upper row, both exact, with S != F so a
swapped routing fails. All legs are settled single-pass captures (no
spanning), and the loss gate is global zero on every leg.

N4 follows the run-1 ruling: O exact and gap-free; L passes when scanned and
EITHER a named gap from the frozen vocabulary references the late module OR
L's edge to the late module states an unwatched prefix (since_ns greater than
the mapping's first_seen_ns) with entries within the L ledger total. The cell
verdict for the L leg stays NON-PASS/UNSUPPORTED (G33): passing means the
boundary is REPORTED, never that the late provider became exact.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
import report_reasons

# The ledgered loop of tests/fixtures/public-cli/gated.c, one call each per iteration.
LEDGER_FUNCTIONS = {
    "C_GenerateRandom",
    "C_DigestInit",
    "C_Digest",
    "C_FindObjectsInit",
    "C_FindObjects",
    "C_FindObjectsFinal",
}
PROVIDER = "libsofthsm2.so"

# OQ4 frozen gap/loss subject allowlist for the N4 late leg, enumerated from
# the product source. Each value cites the production push site. A gap
# referencing the late PID with any other subject FAILs (vocabulary drift is
# harness, never silently accepted). Vocabulary status: SYNTHETIC-ONLY. N4
# has run twice (dev run 2, fedora) with zero late gaps both times, so
# branch (a) and this list are neither confirmed nor corrected against
# live output; the first live late gap confirms or corrects the list.
ALLOWED_LATE_SUBJECTS = {
    "module admission changed": "src/discovery/caller_registry.rs:4885",
    "maps attribution": "src/inspect_system.rs:1854",
    "discovery capped": "src/inspect_system.rs:1900",
    "capture discovery": "src/discovery/scan.rs:3007",
    "process view": "src/discovery/engine.rs:5890",
    "physical provider use preceded first observed semantic registration":
        "src/discovery/caller_registry.rs:3619",
    "entry without mapping evidence": "src/discovery/caller_registry.rs:4906",
    "native witness without a module": "src/discovery/inventory_coordinator.rs:3110",
    "caller admission failed": "src/discovery/inventory_coordinator.rs:2451",
    "native pre-admission rows past their bound":
        "src/discovery/inventory_coordinator.rs:4831",
    "module identity uncertain": "src/discovery/caller_registry.rs:4041",
    "semantic call without mapping evidence": "src/discovery/caller_registry.rs:4956",
}
# Dynamic subjects the product emits for one provider file (never frozen
# strings): the raw maps path (src/discovery/scan.rs:4101), the pinned path
# (src/inspect_system.rs:1828), /proc/<pid>/mem (src/discovery/scan.rs:4041),
# and "device M:m inode I" (src/discovery/scan.rs:4104).

# The product's unbound-use boundary subject (frozen string): native
# witness rows of a module that never bound to a caller incarnation.
# Emitted module-keyed — module id set, pid and caller None — by
# push_witness_gap for UNBOUND_USE_SUBJECT
# (src/discovery/caller_registry.rs:3683,8433-8444,8742-8764). Admitted
# ONLY with the late module id: the same subject on another module is
# not the late boundary, so it stays out of ALLOWED_LATE_SUBJECTS.
UNBOUND_USE_SUBJECT = "used by an unidentified caller image"

# Finite kernel-fallback vocabulary a forced-kernel run may name (anything
# else is drift, never silently accepted). Runtime labels come from
# KernelFallbackReason::label (src/discovery/kernel_identity.rs:529-543)
# plus the fixed target-run-limit detail rendered by
# runtime_fallback_label (src/inspect_system.rs:3185-3191); selection and
# session-setup labels come from IdentityUnavailable::label
# (src/inspect_system.rs:2724-2736); the anchor-install sites note
# anchor_not_installed directly (src/inspect_system.rs:3639, 3755).
# zombie_batch is deliberately excluded: it never becomes the surfaced
# first reason (src/discovery/kernel_identity.rs:521-525).
KERNEL_FALLBACK_LABELS = frozenset({
    "below_threshold",
    "fd_headroom",
    "fd_headroom: target_run_limit",
    "anchor_not_installed",
    "scope_unavailable",
    "deadline",
    "clock_unavailable",
    "stream_invalid",
    "target_unavailable",
    "unvisited",
    "conflicting_duplicate",
    "no_btf",
    "kernel_fix_missing",
    "no_task_iter_pidfd",
    "numbering_mismatch",
    "numbering_unknown",
    "permission_denied",
    "load_failed",
    "probe_failed",
})

KERNEL_PROOF_FINDING = (
    "kernel runs recorded per capture (see runs): a fallback names the "
    "first attempted proof's fallback, null is forced selection with no "
    "proof attempted (the sweep skipped under the 256 cap)"
)


DEVICE_SUBJECT_RE = re.compile(r"^device (\d+):(\d+) inode (\d+)$")


def known_late_subject(subject, late_module, late_key, pid_l,
                       gap_module=None, late_id=None):
    """A late-leg gap subject that names the late module (or a frozen cause).

    Dynamic per-file subjects only pass when they ARE the late module: its
    maps path, its device:ino identity (src/discovery/scan.rs:4104), or
    L's own /proc/<pid>/mem read (src/discovery/scan.rs:4041). An
    unrelated .so, device or mem subject for L's pid FAILs. The frozen
    unbound-use subject passes only module-keyed to the late module.
    """
    if subject in ALLOWED_LATE_SUBJECTS or subject == late_module:
        return True
    if (subject == UNBOUND_USE_SUBJECT and late_id is not None
            and gap_module == late_id):
        return True
    if subject == f"/proc/{pid_l}/mem":
        return True
    match = DEVICE_SUBJECT_RE.match(subject)
    if match is None:
        return False
    return (int(match.group(1)), int(match.group(2)),
            int(match.group(3))) == late_key


def inventory_maps(document, module_suffix=PROVIDER):
    """Caller PIDs, live provider edges per PID, and the caller-id table.

    Only edges whose mapping.state is live (mapped) count; ended edges are
    not edges.
    """
    assert document["schema"] == "p11scope/inventory/v1", document.get("schema")
    pid_of = {c["id"]: c["pid"] for c in document["callers"]}
    paths_of = {m["id"]: m["paths"] for m in document["modules"]}
    edges = {}
    for edge in document["edges"]:
        assert edge["caller"] in pid_of, ("dangling edge caller", edge)
        assert edge["module"] in paths_of, ("dangling edge module", edge)
        if edge["mapping"]["state"] != "mapped":
            continue
        pid = pid_of[edge["caller"]]
        if any(p.endswith(module_suffix) for p in paths_of[edge["module"]]):
            edges.setdefault(pid, []).append(edge["module"])
    return pid_of, edges


def edge_records(document, module_suffix=PROVIDER):
    """{(pid, module id): edge} for provider edges in any mapping state."""
    assert document["schema"] == "p11scope/inventory/v1", document.get("schema")
    pid_of = {c["id"]: c["pid"] for c in document["callers"]}
    paths_of = {m["id"]: m["paths"] for m in document["modules"]}
    records = {}
    for edge in document["edges"]:
        assert edge["caller"] in pid_of, ("dangling edge caller", edge)
        assert edge["module"] in paths_of, ("dangling edge module", edge)
        if any(p.endswith(module_suffix) for p in paths_of[edge["module"]]):
            key = (pid_of[edge["caller"]], edge["module"])
            assert key not in records, ("ambiguous provider edge", key, edge)
            records[key] = edge
    return pid_of, records


def module_keys(document, module_suffix=PROVIDER):
    """{module id: (major, minor, inode)} for provider modules."""
    keys = {}
    for module in document["modules"]:
        if any(p.endswith(module_suffix) for p in module["paths"]):
            device = module["identity"]["device"]
            keys[module["id"]] = (device["major"], device["minor"],
                                  module["identity"]["inode"])
    return keys


def parse_facts(text):
    """facts.log key=value tokens (whitespace-separated; bare tokens ignored)."""
    facts = {}
    for token in text.split():
        if "=" in token:
            key, value = token.split("=", 1)
            facts[key] = value
    return facts


def stat_key(dev_ino):
    """'138:29662859' (stat %d:%i) -> (major, minor, inode), glibc decoding."""
    dev_text, ino_text = dev_ino.split(":")
    dev = int(dev_text)
    major = ((dev >> 8) & 0xFFF) | ((dev >> 32) & ~0xFFF)
    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)
    return (major, minor, int(ino_text))


def unproven_gaps_for(document, pid_of, pid, module_suffix=PROVIDER):
    """The honest overlay gaps for one pid: original_file_unproven on the cell path."""
    return [gap for gap in gaps_for(document, pid_of, pid)
            if (gap.get("subject") or "").endswith(module_suffix)
            and "original_file_unproven" in (gap.get("reason") or "")]


def require_userspace_gap_only(document, label, pids, module_suffix=PROVIDER):
    """A userspace leg never edges the overlay provider: explicit userspace
    disables the kernel witness, so the guard's every overlay join is
    honestly unproven. Every cell pid is scanned yet un-edged and carries
    the unproven gap; no identity loss.
    """
    pid_of, edges = inventory_maps(document, module_suffix)
    for pid in pids:
        assert pid in pid_of.values(), (label, "cell pid unscanned", pid)
        assert pid not in edges, \
            (label, "userspace leg edged the provider", pid, edges.get(pid))
        assert unproven_gaps_for(document, pid_of, pid, module_suffix), \
            (label, "cell pid without the honest gap", pid)
    assert not has_identity_loss(document["gaps"]), (label, "identity loss")


def boundary_line(unwatched_ns, entries):
    return (f"BOUNDARY cell=N4 late-provider unwatched_ns={unwatched_ns} "
            f"entries={entries}")


def assert_late_edge_within_ledger(record, ledger_total):
    """L's edge count/status rule, shared by the gap and prefix branches."""
    status = record["entries"]["coverage"]["state"]
    count = record["entries"]["count"]
    assert status in ("watched_no_use", "counted"), ("L late edge status", status)
    assert count <= ledger_total, ("L entries above its ledger", count,
                                   ledger_total)
    if status == "watched_no_use":
        assert count == 0, ("watched_no_use with entries", count)
    else:
        assert count >= 1, ("counted with zero entries", count)


def gaps_for(document, pid_of, pid, extra_subject=None, extra_device_key=None,
             late_id=None):
    """Gaps referencing one PID: direct pid, caller id, module id, or subject.

    With a late module id, a gap keyed by that module id matches too: the
    product's unbound-use boundary row carries module: Some(id) with pid
    and caller None. With a module subject, its device-identity subject
    and the pid's own /proc mem subject match too: a late gap keyed only
    by module identity is still the late module's gap.
    """
    found = []
    for gap in document["gaps"]:
        if gap.get("pid") == pid:
            found.append(gap)
        elif gap.get("caller") is not None and pid_of.get(gap["caller"]) == pid:
            found.append(gap)
        elif late_id is not None and gap.get("module") == late_id:
            found.append(gap)
        elif extra_subject is not None and (
                gap.get("subject") == extra_subject
                or gap.get("subject") == f"/proc/{pid}/mem"
                or (extra_device_key is not None
                    and _device_subject_key(gap.get("subject")) == extra_device_key)):
            found.append(gap)
    return found


def _device_subject_key(subject):
    """(major, minor, inode) for a device-identity subject, else None."""
    if not isinstance(subject, str):
        return None
    match = DEVICE_SUBJECT_RE.match(subject)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def require_initial_observer(document, label):
    """D1/N4 run on the host: initial observer, no pid_namespace cause."""
    numbering = document["pid_namespace"]
    assert numbering["observer"] == "initial", (label, numbering)
    assert numbering["kernel_pids"] == "initial", (label, numbering)
    assert numbering["proc_pids"] == "observer", (label, numbering)
    for gap in document.get("gaps", []):
        assert gap.get("subject") != "pid namespace", (label, gap)


def require_profile_exact(document, iters, label, module_suffix=PROVIDER):
    """Exactly the workload ledger: six named rows of `iters`, zero loss, initial observer."""
    require_initial_observer(document["evidence"], label)
    evidence = document["evidence"]
    assert document["capture"]["scope"] == "cgroup", (label, document["capture"])
    paths = [m["path"] for m in document["capture"]["modules"]]
    assert len(paths) == 1 and paths[0].endswith(module_suffix), (label, paths)
    assert evidence["attached_probes"] > 0, (label, evidence["attached_probes"])
    assert evidence["event_loss"] == 0, (label, evidence["event_loss"])
    assert evidence["in_flight_at_end"] == 0, (label, evidence["in_flight_at_end"])
    assert evidence["gap_classes"]["observation"]["causes"] == [], (label, evidence)
    assert evidence["verdict_detail"] != "concrete_gap", (label, evidence)
    rows = [f for f in document["functions"] if f["calls"]]
    assert len(rows) == len(LEDGER_FUNCTIONS), (label, rows)
    names = set()
    for row in rows:
        assert row["calls"] == iters, (label, row)
        assert row["errors"] == 0, (label, row)
        assert len(row["names"]) == 1, (label, row)
        names.add(row["names"][0])
    assert names == LEDGER_FUNCTIONS, (label, sorted(names))


def require_span_profile_stale_row(document, iters_b3, label,
                                    module_suffix=PROVIDER):
    """The cgroup-B capture spanning the copy-up: one stale row, exact totals.

    The profile keeps a single module row (no second object: the upper
    ranges refuse as an ambiguous all-plain collision — the named
    profile-spanning gap, disclosed below) and counts the stale twin's
    ledger exactly on it: six named rows of iters_b3, zero errors, no
    loss, no in-flight rows. Any fresh-side leak inflates a total and
    fails. The verdict is honestly lossy (concrete_gap) with the
    refusal published in skipped: B2's in-span round is uncounted but
    never silent.
    """
    modules = [module for module in document["capture"]["modules"]
               if module["path"].endswith(module_suffix)]
    assert len(modules) == 1, (label, "want the one stale row", modules)
    assert modules[0].get("layer") is None, (label, "no layer marker", modules)
    rows = [row for row in document["evidence"]["discovery"]
            if row["path"].endswith(module_suffix)]
    assert len(rows) == 1, (label, "want the one discovery row", rows)
    assert rows[0].get("layer") is None, (label, "no layer marker", rows)
    identity = ((rows[0]["dev"][0], rows[0]["dev"][1]), rows[0]["ino"],
                rows[0]["sha256"])
    for name in sorted(LEDGER_FUNCTIONS):
        named = [row for row in document["functions"]
                 if row.get("names") == [name] and row["calls"]]
        assert len(named) == 1, (label, name, "want the one stale row", named)
        assert named[0]["calls"] == iters_b3, (label, name, named, iters_b3)
        assert named[0]["errors"] == 0, (label, name, named)
        module = named[0]["module"]
        assert ((module["dev"][0], module["dev"][1]), module["ino"],
                module["sha256"]) == identity, (label, name, named)
        assert named[0].get("module_ambiguous") is False, (label, name, named)
    evidence = document["evidence"]
    assert document["capture"]["scope"] == "cgroup", (label, document["capture"])
    require_initial_observer(evidence, label)
    assert evidence["attached_probes"] > 0, (label, evidence)
    assert evidence["event_loss"] == 0, (label, evidence)
    assert evidence["in_flight_at_end"] == 0, (label, evidence)
    assert evidence["verdict_detail"] == "concrete_gap", (label, evidence)
    assert evidence["skipped"], (label, "the upper refusal must be disclosed",
                                 evidence)
    assert evidence["gap_classes"]["observation"]["causes"], (label, evidence)


def has_identity_loss(gaps):
    """A named copy-up loss: reason carries identity_mismatch (src/discovery/identity.rs:757)."""
    return [g for g in gaps if "identity_mismatch" in g.get("reason", "")]


# What gated.c calls before its loop: C_GetFunctionList, C_Initialize,
# C_GetSlotList, C_OpenSession and C_Login. A process that starts after the
# hooks are in place has them in its count; one that started before has not.
SETUP_CALLS = 5


def require_edges(document, label, module_suffix, want, hooked=()):
    """Every process of `want` is on exactly one module with its exact count.

    `want` maps a pid to (module key, calls of its loop); a process that made
    calls may also have all of its set-up calls, and one of `hooked` must have
    them: its file had hooks before it started. Answers {key: module id}.
    """
    pid_of, edges = inventory_maps(document, module_suffix)
    keys = module_keys(document, module_suffix)
    _pid_of, records = edge_records(document, module_suffix)
    used = {}
    for pid, (key, calls) in want.items():
        assert pid in pid_of.values(), (label, "unscanned", pid)
        of_pid = {mid: record for (owner, mid), record in records.items()
                  if owner == pid}
        assert len(of_pid) == 1, (label, "want one module", pid, sorted(of_pid))
        (mid, record), = of_pid.items()
        assert edges.get(pid) == [mid], (label, "no live edge", pid, record)
        assert keys[mid] == key, (label, "wrong module", pid, keys[mid], key)
        mapping = record["mapping"]
        assert mapping["evidence"] == "deep_scan", (label, pid, mapping)
        assert mapping["state"] == "mapped", (label, pid, mapping)
        exact = (calls, calls + SETUP_CALLS) if calls else (0,)
        if pid in hooked:
            exact = (calls + SETUP_CALLS,)
        assert record["entries"]["count"] in exact, \
            (label, "wrong count", pid, record["entries"], calls)
        assert used.setdefault(key, mid) == mid, \
            (label, "one file is two modules", key, used[key], mid)
        assert not unproven_gaps_for(document, pid_of, pid, module_suffix), \
            (label, "assigned yet still carries the gap", pid)
    assert not has_identity_loss(document["gaps"]), (label, "identity loss")
    return used


def copy_up(pre_kernel, pre_userspace, span_kernel, span_userspace,
            fresh_kernel, fresh_userspace, pre_profile_a, pre_profile_b, post_profile_b,
            pid_a, pid_b_pre, pid_b_span, pid_b_post, iters_a, iters_b, iters_b2,
            lane, facts_text, b_pre_round2_pid=None,
            module_suffix=PROVIDER, span_profile=None):
    """D1: one module before the copy, two after it, every call counted once.

    pid_b_pre is B's first process, alive through the span; b_pre_round2_pid
    is a second one of B that maps the old file and makes its iters_b rounds
    after the copy; pid_b_span starts after the copy, maps the new file and
    makes iters_b2 rounds; pid_b_post is B's main process after the restart.
    facts_text is facts.log. span_profile is the profile of B across the copy.
    """
    assert lane in ("A", "B"), lane
    assert isinstance(facts_text, str) and facts_text.strip(), "facts.log is empty"
    facts = parse_facts(facts_text)
    for key in ("stat-a-pre", "stat-b-pre", "sha-b-pre",
                "upper-stat-b", "upper-sha-b", "lower-stack-b"):
        assert key in facts, (f"facts.log names no {key}", sorted(facts))
    lower_stack = int(facts["lower-stack-b"])
    assert lower_stack >= 2, ("B's mount stacks a single lower layer", lower_stack)
    key_a = stat_key(facts["stat-a-pre"])
    key_b = stat_key(facts["stat-b-pre"])
    upper_dev_ino = facts["upper-stat-b"]
    assert upper_dev_ino != facts["stat-b-pre"], \
        ("copy-up changed no inode", upper_dev_ino)
    assert facts["upper-sha-b"] == facts["sha-b-pre"], \
        "copy-up changed bytes (not same-bytes)"
    copy_up_proof = {"upper": upper_dev_ino, "lower": facts["stat-b-pre"],
                     "sha256": facts["sha-b-pre"]}

    documents = (("pre-kernel", pre_kernel, "kernel"),
                 ("pre-userspace", pre_userspace, "userspace"),
                 ("span-kernel", span_kernel, "kernel"),
                 ("span-userspace", span_userspace, "userspace"),
                 ("fresh-kernel", fresh_kernel, "kernel"),
                 ("fresh-userspace", fresh_userspace, "userspace"))
    for label, document, _want in documents:
        require_initial_observer(document, label)
    kernel_proof = {"finding": KERNEL_PROOF_FINDING, "runs": {}}
    for label, document, want in documents:
        identity = document["observation"]["identity"]
        assert identity["backend"] == want, (label, identity)
        if want == "kernel":
            # A forced-kernel capture either attempted kernel proof (the
            # sweep ran: first finite fallback recorded) or attempted
            # none (the sweep skipped under the 256 cap: null is the
            # forced-selection label, never a proof claim).
            fallback = identity["fallback"]
            assert fallback is None or fallback in KERNEL_FALLBACK_LABELS, \
                (label, "kernel run with an unknown fallback", identity)
        kernel_proof["runs"][label] = {"backend": identity["backend"],
                                       "fallback": identity["fallback"]}

    calls = len(LEDGER_FUNCTIONS)
    require_edges(pre_kernel, "pre-kernel", module_suffix,
                  {pid_a: (key_a, 0), pid_b_pre: (key_a, 0)})
    # The file has one module, under the first path that was seen.
    assert key_b not in module_keys(pre_kernel, module_suffix).values(), \
        ("pre-kernel lists B's path as a second module", key_b)
    require_userspace_gap_only(pre_userspace, "pre-userspace",
                               [pid_a, pid_b_pre], module_suffix)
    require_profile_exact(pre_profile_a, iters_a, "pre-profile-a", module_suffix)
    require_profile_exact(pre_profile_b, iters_b, "pre-profile-b", module_suffix)

    assert b_pre_round2_pid is not None, "round-2 twin pid is required"
    span_modules = require_edges(
        span_kernel, "span-kernel", module_suffix,
        {pid_a: (key_a, 0), pid_b_pre: (key_a, 0),
         b_pre_round2_pid: (key_a, calls * iters_b),
         pid_b_span: (key_b, calls * iters_b2)},
        # The other new process maps a file that nobody had before it.
        hooked=(b_pre_round2_pid,))
    require_userspace_gap_only(
        span_userspace, "span-userspace",
        [pid_a, pid_b_pre, pid_b_span, b_pre_round2_pid], module_suffix)
    assert span_profile is not None, "span profile of B is required"
    require_span_profile_stale_row(span_profile, iters_b, "span-profile-b",
                                   module_suffix)

    fresh_modules = require_edges(fresh_kernel, "fresh-kernel", module_suffix,
                                  {pid_a: (key_a, 0), pid_b_post: (key_b, 0)})
    require_userspace_gap_only(fresh_userspace, "fresh-userspace",
                               [pid_a, pid_b_post], module_suffix)
    require_profile_exact(post_profile_b, iters_b, "post-profile-b", module_suffix)
    return {"check": "copy-up", "ok": True, "lane": lane,
            "span_modules": {"old": span_modules[key_a], "new": span_modules[key_b]},
            "fresh_modules": {"a": fresh_modules[key_a], "b": fresh_modules[key_b]},
            "copy_up_proof": copy_up_proof,
            "lower_stack_b": lower_stack,
            "kernel_proof": kernel_proof}


def late_reported(document, pid_o, pid_l, late_module, iters_l, iters_o,
                  module_suffix=PROVIDER):
    """N4: O exact and gap-free; L scanned and reported, never silently zero.

    L passes when scanned and EITHER (a) a named gap that names the late
    module (its path, its device:ino identity, its module id with the
    frozen unbound-use subject, or a frozen cause subject)
    OR (b) L's edge to the late module states an unwatched prefix
    (since_ns greater than that mapping's first_seen_ns) with entries
    within the L ledger total and status watched_no_use or counted. The
    ledger bound and status check apply to L's edge in BOTH branches. The
    L verdict stays NON-PASS/UNSUPPORTED (G33): passing means the late
    boundary is REPORTED, never that the late provider became exact.
    """
    require_initial_observer(document, "n4")
    assert isinstance(iters_l, int) and iters_l >= 1, \
        ("bad L ledger iterations", iters_l)
    assert isinstance(iters_o, int) and iters_o >= 1, \
        ("bad O ledger iterations", iters_o)
    ledger_total = len(LEDGER_FUNCTIONS) * iters_l
    pid_of, edges = inventory_maps(document, module_suffix)
    scanned = set(pid_of.values())
    assert pid_o in scanned, ("O never scanned", pid_o, sorted(scanned))
    assert pid_l in scanned, ("L never scanned: silently zero", pid_l, sorted(scanned))
    assert pid_o in edges, ("O has no provider edge", pid_o, sorted(edges))
    assert not gaps_for(document, pid_of, pid_o), ("O is not gap-free", pid_o)
    _o_pid_of, o_records = edge_records(document, module_suffix)
    o_edges = [o_records[(pid_o, mid)] for mid in edges[pid_o]]
    assert all(record["entries"]["coverage"]["state"] == "counted"
               for record in o_edges), ("O edge is not counted", pid_o)
    assert sum(record["entries"]["count"] for record in o_edges) == \
        len(LEDGER_FUNCTIONS) * iters_o, ("O edge is not exact", pid_o)
    late_ids = [m["id"] for m in document["modules"] if late_module in m["paths"]]
    assert len(late_ids) == 1, ("no single late module", late_module, late_ids)
    late_id = late_ids[0]
    late_record = next(m for m in document["modules"] if m["id"] == late_id)
    late_device = late_record["identity"]["device"]
    late_key = (late_device["major"], late_device["minor"],
                late_record["identity"]["inode"])
    late_gaps = gaps_for(document, pid_of, pid_l, late_module, late_key,
                         late_id=late_id)
    for gap in late_gaps:
        assert known_late_subject(gap.get("subject", ""), late_module,
                                  late_key, pid_l,
                                  gap_module=gap.get("module"),
                                  late_id=late_id), \
            ("unknown late gap subject", gap)
    named = [gap for gap in late_gaps if gap.get("reason")]
    _pid_of, records = edge_records(document, module_suffix)
    late_edges = sorted(mid for (pid, mid) in records
                        if pid == pid_l and mid == late_id)
    assert len(late_edges) <= 1, ("ambiguous L late edge", pid_l, late_edges)
    if named:
        verdict = "edge-with-gap" if pid_l in edges else "no-edge-with-gap"
        if late_edges:
            record = records[(pid_l, late_id)]
            assert_late_edge_within_ledger(record, ledger_total)
            since_ns = record["entries"]["coverage"]["since_ns"]
            first_seen_ns = record["mapping"]["first_seen_ns"]
            if isinstance(since_ns, int) and isinstance(first_seen_ns, int):
                unwatched_ns = since_ns - first_seen_ns
            else:
                unwatched_ns = "unknown"
            boundary = {"late_module": late_module, "module": late_id,
                        "unwatched_ns": unwatched_ns,
                        "entries": record["entries"]["count"],
                        "since_ns": since_ns, "first_seen_ns": first_seen_ns,
                        "status": record["entries"]["coverage"]["state"],
                        "gap_subjects": sorted(g.get("subject", "") for g in named)}
        else:
            boundary = {"late_module": late_module, "module": late_id,
                        "unwatched_ns": "unknown", "entries": "none",
                        "since_ns": None, "first_seen_ns": None, "status": "none",
                        "gap_subjects": sorted(g.get("subject", "") for g in named)}
        return {"check": "late-reported", "ok": True, "late": verdict,
                "owned_edges": sorted(edges), "late_gaps": len(late_gaps),
                "boundary": boundary}
    assert len(late_edges) == 1, ("L silently zero: no late edge and no named gap",
                                  pid_l)
    record = records[(pid_l, late_id)]
    assert record["mapping"]["state"] == "mapped", ("L late edge is not mapped", record)
    since_ns = record["entries"]["coverage"]["since_ns"]
    first_seen_ns = record["mapping"]["first_seen_ns"]
    assert isinstance(since_ns, int) and isinstance(first_seen_ns, int), \
        ("L late edge states no watch window", since_ns, first_seen_ns)
    assert since_ns > first_seen_ns, \
        ("L silently zero: no named gap and no unwatched prefix", pid_l,
         since_ns, first_seen_ns)
    assert_late_edge_within_ledger(record, ledger_total)
    status = record["entries"]["coverage"]["state"]
    count = record["entries"]["count"]
    boundary = {"late_module": late_module, "module": late_id,
                "unwatched_ns": since_ns - first_seen_ns, "entries": count,
                "since_ns": since_ns, "first_seen_ns": first_seen_ns,
                "status": status, "gap_subjects": []}
    return {"check": "late-reported", "ok": True, "late": "unwatched-prefix",
            "owned_edges": sorted(edges), "late_gaps": len(late_gaps),
            "boundary": boundary}


def changed_caller_line(pid):
    return (f"D1-changed cell=D1-changed copy-up-stale-caller resolved: "
            f"pid={pid} edge=lower-module mapped (stale ranges joined the "
            f"witness-proven lower file; the upper copy is its own module; "
            f"no gap)")


def require_changed_profile_dual_rows(document, iters_s, iters_f, lower_sha,
                                      upper_sha, label,
                                      module_suffix=PROVIDER):
    """The cgroup-B profile over the different-bytes copy-up: two exact rows.

    The lower row carries the stale ledger S with the pre_copy_up marker;
    the upper row carries the fresh ledger F with no marker. Both rows
    exact (zero errors, unambiguous), zero loss, zero in-flight rows: a
    same-bytes collapse, a swapped routing, or a dropped side fails.
    """
    modules = [module for module in document["capture"]["modules"]
               if module["path"].endswith(module_suffix)]
    assert len(modules) == 2, (label, "want the lower and upper rows",
                               modules)
    by_sha = {}
    for module in modules:
        assert isinstance(module.get("sha256"), str), (label, module)
        by_sha[module["sha256"]] = module
    assert set(by_sha) == {lower_sha, upper_sha}, \
        (label, "row identities", sorted(by_sha))
    rows = [row for row in document["evidence"]["discovery"]
            if row["path"].endswith(module_suffix)]
    assert len(rows) == 2, (label, "want the lower and upper rows", rows)
    lower_rows = [row for row in rows if row.get("sha256") == lower_sha]
    upper_rows = [row for row in rows if row.get("sha256") == upper_sha]
    assert len(lower_rows) == 1 and len(upper_rows) == 1, \
        (label, "row identities", rows)
    assert lower_rows[0].get("layer") == "pre_copy_up", \
        (label, "lower row unmarked", lower_rows)
    assert upper_rows[0].get("layer") is None, \
        (label, "marker off the lower row", upper_rows)
    for name in sorted(LEDGER_FUNCTIONS):
        named = [row for row in document["functions"]
                 if row.get("names") == [name] and row["calls"]]
        assert len(named) == 2, \
            (label, name, "want the stale and fresh rows", named)
        by_module = {}
        for row in named:
            module = row.get("module")
            assert isinstance(module, dict), (label, name, row)
            assert isinstance(module.get("sha256"), str), (label, name, row)
            by_module[module["sha256"]] = row
        assert set(by_module) == {lower_sha, upper_sha}, \
            (label, name, "row identities", sorted(by_module))
        assert by_module[lower_sha]["calls"] == iters_s, \
            (label, name, "stale count", by_module[lower_sha], iters_s)
        assert by_module[upper_sha]["calls"] == iters_f, \
            (label, name, "fresh count", by_module[upper_sha], iters_f)
        for row in named:
            assert row["errors"] == 0, (label, name, row)
            assert row.get("module_ambiguous") is False, (label, name, row)
    evidence = document["evidence"]
    assert document["capture"]["scope"] == "cgroup", (label, document["capture"])
    require_initial_observer(evidence, label)
    assert evidence["attached_probes"] > 0, (label, evidence)
    assert evidence["event_loss"] == 0, (label, evidence)
    assert evidence["in_flight_at_end"] == 0, (label, evidence)
    assert evidence["verdict_detail"] != "concrete_gap", (label, evidence)
    assert evidence["gap_classes"]["observation"]["causes"] == [], (label, evidence)


def require_changed_profile_mid_rows(document, iters_s, lower_sha,
                                     upper_sha, label,
                                     module_suffix=PROVIDER):
    """The mid-window cgroup-B profile: stale exact, fresh unattributed.

    Discovery attaches once at capture start, when only the lower file
    exists: exactly one module and one discovery row, both the lower
    sha, the discovery row unmarked (one file at attach time means no
    pair marker). Each ledgered name counts the stale ledger S on the
    lower row, zero errors, unambiguous; no function, discovery, or
    module row may name the upper sha (the upper file never joins a
    profile that started before the patch). The miss is disclosed, not
    silent: provider_changed is true, the observation is lossy with
    provider_changed among its causes, and the verdict is concrete_gap.
    Zero event loss, zero in-flight rows: the loss is the unprobed
    upper file, nothing else.
    """
    modules = [module for module in document["capture"]["modules"]
               if module["path"].endswith(module_suffix)]
    assert len(modules) == 1, (label, "want only the lower row", modules)
    assert modules[0].get("sha256") == lower_sha, (label, modules)
    rows = [row for row in document["evidence"]["discovery"]
            if row["path"].endswith(module_suffix)]
    assert len(rows) == 1, (label, "want only the lower row", rows)
    assert rows[0].get("sha256") == lower_sha, (label, rows)
    assert rows[0].get("layer") is None, (label, "lower row marked", rows)
    for name in sorted(LEDGER_FUNCTIONS):
        named = [row for row in document["functions"]
                 if row.get("names") == [name] and row["calls"]]
        assert len(named) == 1, \
            (label, name, "want only the stale row", named)
        module = named[0].get("module")
        assert isinstance(module, dict), (label, name, named[0])
        assert module.get("sha256") == lower_sha, (label, name, named[0])
        assert named[0]["calls"] == iters_s, \
            (label, name, "stale count", named[0], iters_s)
        assert named[0]["errors"] == 0, (label, name, named[0])
        assert named[0].get("module_ambiguous") is False, \
            (label, name, named[0])
    for row in document["functions"]:
        module = row.get("module") or {}
        assert module.get("sha256") != upper_sha, \
            (label, "the upper file joined the window", row)
    evidence = document["evidence"]
    assert document["capture"]["scope"] == "cgroup", (label, document["capture"])
    require_initial_observer(evidence, label)
    assert evidence["attached_probes"] > 0, (label, evidence)
    assert evidence["event_loss"] == 0, (label, evidence)
    assert evidence["in_flight_at_end"] == 0, (label, evidence)
    assert evidence["provider_changed"] is True, (label, evidence)
    assert evidence["verdict_detail"] == "concrete_gap", (label, evidence)
    observation = evidence["gap_classes"]["observation"]
    assert observation["status"] == "lossy", (label, evidence)
    assert "provider_changed" in observation["causes"], (label, evidence)


def copy_up_changed(kernel, userspace, profile, pid_b_pre, pid_b2, iters_s,
                    iters_f, run_note, facts_text, module_suffix=PROVIDER,
                    mid=False):
    """D1-changed: different-bytes copy-up, both mappers ledgered, both exact.

    pid_b_pre mapped the provider before the copy-up and keeps the lower
    file; pid_b2 mapped after and runs the upper copy. facts_text is
    facts.log, which proves the copy-up changed both the inode and the
    bytes (an unmapped-byte patch). The kernel leg attributes B-pre to the witness-proven
    lower module and B2 to the upper module (the pair routes by proof:
    one maps key or two, the sha split decides); the userspace leg
    honestly gaps both joins (no witness, no edges — the negative); the
    cgroup-B profile counts the stale ledger S on the pre_copy_up row
    and the fresh ledger F on the upper row, both exact. S and F differ
    so a swapped routing fails. With mid=True the profile started before
    the patch: only the lower row is exact and the fresh ledger is
    unattributed but disclosed (provider_changed, lossy observation).
    """
    assert isinstance(facts_text, str) and facts_text.strip(), "facts.log is empty"
    facts = parse_facts(facts_text)
    for key in ("stat-b-pre", "sha-b-pre", "upper-stat-b", "upper-sha-b",
                "lower-stack-b"):
        assert key in facts, (f"facts.log names no {key}", sorted(facts))
    lower_stack = int(facts["lower-stack-b"])
    assert lower_stack >= 2, ("B's mount stacks a single lower layer", lower_stack)
    lower_key = stat_key(facts["stat-b-pre"])
    lower_sha = facts["sha-b-pre"]
    upper_sha = facts["upper-sha-b"]
    assert facts["upper-stat-b"] != facts["stat-b-pre"], \
        ("copy-up changed no inode", facts["upper-stat-b"])
    assert upper_sha != lower_sha, \
        "copy-up changed no bytes (not different-bytes)"
    assert iters_s != iters_f, \
        "equal ledgers cannot pin the routing direction"
    copy_up_proof = {"upper": facts["upper-stat-b"], "lower": facts["stat-b-pre"],
                     "lower_sha256": lower_sha, "upper_sha256": upper_sha}

    for label, document in (("kernel", kernel), ("userspace", userspace)):
        require_initial_observer(document, label)
    kernel_proof = {"finding": KERNEL_PROOF_FINDING, "runs": {}}
    for label, document, want in (("kernel", kernel, "kernel"),
                                  ("userspace", userspace, "userspace")):
        identity = document["observation"]["identity"]
        assert identity["backend"] == want, (label, identity)
        if want == "kernel":
            fallback = identity["fallback"]
            assert fallback is None or fallback in KERNEL_FALLBACK_LABELS, \
                (label, "kernel run with an unknown fallback", identity)
        kernel_proof["runs"][label] = {"backend": identity["backend"],
                                       "fallback": identity["fallback"]}

    # Kernel: exactly the lower and upper provider modules; B-pre edges
    # only the lower (mapped, deep_scan, gap-free), B2 only the upper
    # (mapped, deep_scan, gap-free). No identity loss anywhere.
    label = "kernel"
    provider_modules = [module for module in kernel["modules"]
                        if any(p.endswith(module_suffix)
                               for p in module["paths"])]
    assert len(provider_modules) == 2, \
        (label, "want the lower and upper modules", provider_modules)
    lower_ids = [m["id"] for m in provider_modules
                 if m.get("identity", {}).get("sha256") == lower_sha]
    upper_ids = [m["id"] for m in provider_modules
                 if m.get("identity", {}).get("sha256") == upper_sha]
    assert len(lower_ids) == 1 and len(upper_ids) == 1, \
        (label, "module identities", provider_modules)
    assert lower_ids != upper_ids, (label, "one row carries both files")
    lower_mod = next(m for m in provider_modules if m["id"] == lower_ids[0])
    upper_mod = next(m for m in provider_modules if m["id"] == upper_ids[0])
    lower_device = lower_mod["identity"]["device"]
    assert (lower_device["major"], lower_device["minor"],
            lower_mod["identity"]["inode"]) == lower_key, \
        (label, "lower module off B's pre key", lower_mod, lower_key)
    upper_device = upper_mod["identity"]["device"]
    k_pid, k_edges = inventory_maps(kernel, module_suffix)
    _k_pid, k_records = edge_records(kernel, module_suffix)
    assert pid_b_pre in k_edges, (label, pid_b_pre, sorted(k_edges))
    assert pid_b2 in k_edges, (label, pid_b2, sorted(k_edges))
    assert sorted(k_edges[pid_b_pre]) == lower_ids, \
        (label, "B-pre edges", pid_b_pre, k_edges.get(pid_b_pre), lower_ids)
    assert sorted(k_edges[pid_b2]) == upper_ids, \
        (label, "B2 edges", pid_b2, k_edges.get(pid_b2), upper_ids)
    for pid, mod in ((pid_b_pre, lower_ids[0]), (pid_b2, upper_ids[0])):
        mapping = k_records[(pid, mod)]["mapping"]
        assert mapping["evidence"] == "deep_scan", (label, pid, mapping)
        assert mapping["state"] == "mapped", (label, pid, mapping)
    for pid in (pid_b_pre, pid_b2):
        assert not unproven_gaps_for(kernel, k_pid, pid, module_suffix), \
            (label, "joined yet still carries the gap", pid)
    assert not has_identity_loss(kernel["gaps"]), (label, "identity loss")

    # Userspace: the negative — both joins honestly gapped, never edged.
    require_userspace_gap_only(userspace, "userspace", [pid_b_pre, pid_b2],
                               module_suffix)

    assert "copy-up-stale-caller" in run_note, \
        "run log without the copy-up-stale-caller disclosure"
    for token in ("lower", "upper", "pre_copy_up"):
        assert token in run_note, \
            ("run log without the copy-up proof facts", token)

    if mid:
        require_changed_profile_mid_rows(profile, iters_s, lower_sha,
                                         upper_sha, "profile-b",
                                         module_suffix)
    else:
        require_changed_profile_dual_rows(profile, iters_s, iters_f,
                                          lower_sha, upper_sha, "profile-b",
                                          module_suffix)
    return {"check": "copy-up-changed", "ok": True,
            "lower_module": {"id": lower_ids[0],
                             "dev": [lower_device["major"],
                                     lower_device["minor"]],
                             "ino": lower_mod["identity"]["inode"],
                             "sha256": lower_sha},
            "upper_module": {"id": upper_ids[0],
                             "dev": [upper_device["major"],
                                     upper_device["minor"]],
                             "ino": upper_mod["identity"]["inode"],
                             "sha256": upper_sha},
            "copy_up_proof": copy_up_proof,
            "lower_stack_b": lower_stack,
            "kernel_proof": kernel_proof,
            "stale_caller": changed_caller_line(pid_b_pre)}


MIDCAPTURE_STAMPS = ("t-profile-ready", "t-bpre-ledger", "t-patch",
                     "t-b2-ledger", "t-profile-end")


def copy_up_midcapture(kernel, userspace, profile, pid_b_pre, pid_b2,
                       iters_s, iters_f, run_note, facts_text,
                       module_suffix=PROVIDER):
    """D1-changed-midcapture: the patch lands DURING the running profile.

    Same legs as D1-changed, but the cgroup-B profile starts while B
    maps the single pre-copy-up file: B-pre's stale ledger completes
    inside the window, the unmapped-byte patch copies the file up
    mid-window, and the second mapper ledgers fresh on the upper copy
    before the window ends. The driver records the five window stamps in
    facts.log; they must be strictly increasing (fixed-width %s%N, so
    string order is time order), which proves the patch is strictly
    inside the capture window. The settled inventories judge exactly as
    D1-changed: the kernel leg attributes B-pre to the witness-proven
    lower module and B2 to the upper module, the userspace leg honestly
    gaps both joins. The profile cannot: discovery attaches once at
    capture start, so only the lower row is exact (the stale ledger S)
    and the fresh ledger is unattributed — disclosed as provider_changed
    with a lossy observation and a concrete_gap verdict, never silent.
    """
    facts = parse_facts(facts_text)
    for key in MIDCAPTURE_STAMPS:
        assert key in facts, (f"facts.log names no {key}", sorted(facts))
    stamps = [facts[key] for key in MIDCAPTURE_STAMPS]
    assert all(stamp.isdigit() for stamp in stamps), \
        ("window stamps are not %s%N", stamps)
    assert stamps == sorted(stamps) and len(set(stamps)) == len(stamps), \
        ("the copy-up is not strictly inside the capture window", stamps)
    assert "mid-capture" in run_note, \
        "run log does not name the mid-capture mode"
    result = copy_up_changed(kernel, userspace, profile, pid_b_pre, pid_b2,
                             iters_s, iters_f, run_note, facts_text,
                             module_suffix, mid=True)
    result["check"] = "copy-up-midcapture"
    result["window"] = dict(zip(MIDCAPTURE_STAMPS, stamps))
    return result


# ---------------------------------------------------------------- self-test


ST_PIDS = [101, 102, 103, 104, 105, 201, 202]
ST_KEY_A = (0, 138, 100)
ST_KEY_B = (0, 140, 100)
ST_PROVIDER = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"


def st_edge(pid, module, evidence="deep_scan", state="mapped", count=0,
            cov="unknown", since=None, first_seen=1000, lossy=None,
            reason=None):
    return {"pid": pid, "module": module, "evidence": evidence, "state": state,
            "count": count, "cov": cov, "since": since,
            "first_seen": first_seen, "lossy": lossy, "reason": reason}


def good_inventory(edges, gaps=(), observer="initial", backend="kernel",
                   fallback="anchor_not_installed",
                   modules=(("m7", ST_KEY_A, ST_PROVIDER),)):
    callers = [{"id": f"c{i}", "pid": pid} for i, pid in enumerate(ST_PIDS)]
    by_pid = {pid: f"c{i}" for i, pid in enumerate(ST_PIDS)}
    return {
        "schema": "p11scope/inventory/v1",
        "observation": {"identity": {"backend": backend, "fallback": fallback}},
        "callers": callers,
        "modules": [{"id": mid, "paths": [path],
                     "identity": {"device": {"major": key[0], "minor": key[1]},
                                  "inode": key[2]}}
                    for mid, key, path in modules],
        "edges": [{"caller": by_pid[item["pid"]], "module": item["module"],
                   "mapping": {"evidence": item["evidence"], "state": item["state"],
                               "first_seen_ns": item["first_seen"]},
                   "entries": {"count": item["count"],
                               "coverage": {"state": item["cov"],
                                            "reason": item.get("reason"),
                                            "since_ns": item["since"],
                                            "lossy": item["lossy"]}}}
                 for item in edges],
        "gaps": [{"subject": subject, "reason": reason, "caller": None,
                  "module": None, "pid": pid} for subject, reason, pid in gaps],
        "pid_namespace": {"observer": observer, "kernel_pids": "initial",
                          "proc_pids": "observer"},
    }


def good_profile(iters=400):
    path = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
    return {
        "capture": {"scope": "cgroup", "modules": [{"path": path}]},
        "evidence": {
            "attached_probes": 136,
            "event_loss": 0,
            "in_flight_at_end": 0,
            "verdict_detail": "attribution_only",
            "pid_namespace": {"observer": "initial", "kernel_pids": "initial",
                              "proc_pids": "observer"},
            "gap_classes": {"observation": {"causes": [], "status": "exact"}},
        },
        "functions": [{"calls": iters, "errors": 0, "names": [n]} for n in sorted(LEDGER_FUNCTIONS)]
        + [{"calls": 0, "errors": 0, "names": ["C_Login"]}],
    }


ST_MODULES_PRE = (("m7", ST_KEY_A, ST_PROVIDER),)
ST_MODULES_SPAN = (("m7", ST_KEY_A, ST_PROVIDER), ("m8", ST_KEY_B, ST_PROVIDER))
ST_FACTS = ("stat-a-pre=138:100 941088 sha-a-pre=abc\n"
            "stat-b-pre=140:100 941088 sha-b-pre=abc lower-stack-b=3\n"
            "upper-stat-b=51:200 941088 upper-sha-b=abc\n")
def st_pre_edges():
    return [st_edge(101, "m7"), st_edge(102, "m7")]


ST_STALE_GAP = "original_file_unproven: the kernel witness proved another file"
ST_USERSPACE_GAP = ("original_file_unproven: kernel witness unavailable: "
                    "explicit userspace disables the kernel witness")


def st_unproven_gap(pid):
    return (ST_PROVIDER, ST_USERSPACE_GAP, pid)


def st_span_edges():
    return [st_edge(101, "m7"), st_edge(102, "m7"),
            st_edge(105, "m7", count=1505, cov="counted"),
            st_edge(104, "m8", count=6, cov="counted")]


def good_span_profile(b3_iters=250):
    identity = {"dev": [0, 140], "ino": 100, "sha256": "abc"}
    return {
        "capture": {"scope": "cgroup", "modules": [{"path": ST_PROVIDER}]},
        "evidence": {
            "discovery": [{"path": ST_PROVIDER, "dev": [0, 140], "ino": 100,
                           "sha256": "abc", "build_id": "bd"}],
            "attached_probes": 136,
            "event_loss": 0,
            "in_flight_at_end": 0,
            "verdict_detail": "concrete_gap",
            "skipped": [{"name": "discovery subject",
                         "reason": report_reasons.text("PHYSICAL_IDENTITY_AMBIGUITY")}],
            "pid_namespace": {"observer": "initial", "kernel_pids": "initial",
                              "proc_pids": "observer"},
            "gap_classes": {"observation": {"causes": ["skipped",
                                                       "pid_descendant_gaps"],
                                            "status": "lossy"}},
        },
        "functions": [{"names": [name], "calls": b3_iters, "errors": 0,
                       "module": dict(identity), "module_ambiguous": False}
                      for name in sorted(LEDGER_FUNCTIONS)]
        + [{"calls": 0, "errors": 0, "names": ["C_Login"], "module": None}],
    }


def good_gap_only(*pids):
    return good_inventory([], [st_unproven_gap(pid) for pid in pids],
                          backend="userspace", fallback=None, modules=())


def good_copy_up(lane="B"):
    return {
        "pre_kernel": good_inventory(st_pre_edges(), backend="kernel",
                                     fallback="anchor_not_installed",
                                     modules=ST_MODULES_PRE),
        "pre_userspace": good_gap_only(101, 102),
        "span_kernel": good_inventory(st_span_edges(), backend="kernel",
                                      fallback="anchor_not_installed",
                                      modules=ST_MODULES_SPAN),
        "span_userspace": good_gap_only(101, 102, 104, 105),
        "fresh_kernel": good_inventory([st_edge(101, "m7"), st_edge(103, "m8")],
                                       backend="kernel",
                                       fallback="anchor_not_installed",
                                       modules=ST_MODULES_SPAN),
        "fresh_userspace": good_gap_only(101, 103),
        "pre_profile_a": good_profile(400),
        "pre_profile_b": good_profile(250),
        "post_profile_b": good_profile(250),
        "span_profile": good_span_profile(),
        "pid_a": 101,
        "pid_b_pre": 102,
        "pid_b_span": 104,
        "pid_b_post": 103,
        "iters_a": 400,
        "iters_b": 250,
        "iters_b2": 1,
        "lane": lane,
        "facts_text": ST_FACTS,
        "b_pre_round2_pid": 105,
    }


def st_add_ambient(document, pid=999, count=0):
    """An ambient host provider edge outside the cell (agreement ignores it)."""
    document["callers"].append({"id": "camb", "pid": pid})
    document["modules"].append(
        {"id": "m9", "paths": [ST_PROVIDER],
         "identity": {"device": {"major": 0, "minor": 35}, "inode": 356176}})
    document["edges"].append(
        {"caller": "camb", "module": "m9",
         "mapping": {"evidence": "deep_scan", "state": "mapped",
                     "first_seen_ns": 1000},
         "entries": {"count": count,
                     "coverage": {"state": "unknown", "since_ns": None,
                                  "lossy": None}}})


def refuses(label, check):
    try:
        check()
    except (AssertionError, KeyError, IndexError, TypeError, ValueError):
        print(f"container-cells mutation rejected: {label}")
        return
    raise SystemExit(f"container-cells mutation accepted: {label}")


def accepts(label, check):
    """The check must pass (an accepts-case); a refusal fails the self-test."""
    check()
    print(f"container-cells mutation accepted: {label}")


def self_test():
    healthy = copy_up(**good_copy_up("B"))
    assert healthy["span_modules"] == {"old": "m7", "new": "m8"}
    assert healthy["lower_stack_b"] == 3
    assert "no proof attempted" in healthy["kernel_proof"]["finding"]
    assert copy_up(**good_copy_up("A"))["lane"] == "A"
    assert boundary_line(1000, 0) == \
        "BOUNDARY cell=N4 late-provider unwatched_ns=1000 entries=0"

    def mutate_copy(label, **overrides):
        inputs = {**good_copy_up("B"), **overrides}
        refuses(label, lambda: copy_up(**inputs))

    def kernel(edges, gaps=(), modules=ST_MODULES_SPAN, **more):
        return good_inventory(edges, gaps, modules=modules, **more)

    def span_with(pid, *edges):
        """The span with other edges for one process."""
        return kernel([item for item in st_span_edges() if item["pid"] != pid]
                      + list(edges))

    mutate_copy("one file listed twice",
                pre_kernel=kernel([st_edge(101, "m7"), st_edge(102, "m8")]))
    mutate_copy("an unused second module",
                pre_kernel=kernel(st_pre_edges()))
    mutate_copy("a process without its module",
                pre_kernel=kernel([st_edge(101, "m7")], modules=ST_MODULES_PRE))
    mutate_copy("a call counted twice",
                span_kernel=span_with(105, st_edge(105, "m7", count=3000)))
    assert copy_up(**{**good_copy_up("B"), "span_kernel": span_with(
        105, st_edge(105, "m7", count=1505))})["ok"] is True
    mutate_copy("a set-up call lost",
                span_kernel=span_with(105, st_edge(105, "m7", count=1504)))
    mutate_copy("more calls than were made",
                span_kernel=span_with(105, st_edge(105, "m7", count=1506)))
    mutate_copy("a call lost",
                span_kernel=span_with(105, st_edge(105, "m7", count=1499)))
    mutate_copy("a call at both modules",
                span_kernel=span_with(105, st_edge(105, "m7", count=1500),
                                      st_edge(105, "m8", count=1500)))
    mutate_copy("the new file taken for the old one",
                span_kernel=span_with(104, st_edge(104, "m7", count=6)))
    mutate_copy("the old file taken for the new one",
                span_kernel=span_with(102, st_edge(102, "m8")))
    mutate_copy("the calls at the new file are missing",
                span_kernel=span_with(104, st_edge(104, "m8")))
    mutate_copy("an edge that ended",
                span_kernel=span_with(102, st_edge(102, "m7", state="ended")))
    mutate_copy("an edge without a scan",
                span_kernel=span_with(102, st_edge(102, "m7", evidence="maps_match")))
    mutate_copy("assigned with a gap",
                span_kernel=kernel(st_span_edges(), [(ST_PROVIDER, ST_STALE_GAP, 102)]))
    mutate_copy("identity loss",
                span_kernel=kernel(st_span_edges(), [("x", "identity_mismatch", None)]))
    mutate_copy("nested observer", pre_kernel=kernel(
        st_pre_edges(), observer="nested", modules=ST_MODULES_PRE))
    mutate_copy("kernel leg without the kernel", pre_kernel=kernel(
        st_pre_edges(), backend="userspace", fallback=None, modules=ST_MODULES_PRE))
    mutate_copy("unknown fallback", pre_kernel=kernel(
        st_pre_edges(), fallback="frobnicate", modules=ST_MODULES_PRE))
    mutate_copy("userspace leg assigns", pre_userspace=good_inventory(
        [st_edge(101, "m7")], [st_unproven_gap(101), st_unproven_gap(102)],
        backend="userspace", fallback=None, modules=ST_MODULES_PRE))
    mutate_copy("userspace leg is silent", pre_userspace=good_gap_only(101))
    no_proof = good_copy_up("B")
    for key in ("pre_kernel", "span_kernel", "fresh_kernel"):
        no_proof[key]["observation"]["identity"]["fallback"] = None
    assert copy_up(**no_proof)["kernel_proof"]["runs"]["span-kernel"] == \
        {"backend": "kernel", "fallback": None}
    # Another user of the provider on the host is not part of the cell.
    ambient = good_copy_up("B")
    st_add_ambient(ambient["pre_kernel"], count=3)
    assert copy_up(**ambient)["ok"] is True
    mutate_copy("second process of B missing", b_pre_round2_pid=None)
    mutate_copy("pre profile wrong count", pre_profile_b=good_profile(251))
    mutate_copy("pre profile event loss", pre_profile_a={
        **good_profile(400),
        "evidence": {**good_profile(400)["evidence"], "event_loss": 2}})
    mutate_copy("post profile wrong count", post_profile_b=good_profile(249))
    mutate_copy("span profile missing", span_profile=None)
    mutate_copy("span profile wrong count", span_profile=good_span_profile(251))
    silent = good_span_profile()
    silent["evidence"]["skipped"] = []
    mutate_copy("span profile silent about the new file", span_profile=silent)
    mutate_copy("restarted B without its module",
                fresh_kernel=kernel([st_edge(101, "m7")]))
    mutate_copy("restarted B on the old module",
                fresh_kernel=kernel([st_edge(101, "m7"), st_edge(103, "m7")]))
    mutate_copy("single lower layer",
                facts_text=ST_FACTS.replace("lower-stack-b=3", "lower-stack-b=1"))
    mutate_copy("no copy", facts_text=ST_FACTS.replace("51:200", "140:100"))
    mutate_copy("other bytes",
                facts_text=ST_FACTS.replace("upper-sha-b=abc", "upper-sha-b=x"))
    mutate_copy("unknown lane", lane="C")

    ch_lower_sha = "a" * 64
    ch_upper_sha = "b" * 64
    ch_facts = ("stat-a-pre=138:100 941088 sha-a-pre=" + ch_lower_sha + "\n"
                "stat-b-pre=140:100 941088 sha-b-pre=" + ch_lower_sha +
                " lower-stack-b=3\n"
                "upper-stat-b=51:200 941088 upper-sha-b=" + ch_upper_sha + "\n")
    ch_note = ("run log: copy-up-stale-caller disclosed for B-pre "
               "(witness-proven lower on its key with layer pre_copy_up, "
               "upper copy its own module, both mappers ledgered exact)")
    ch_modules = (("m8", ST_KEY_B, ST_PROVIDER), ("m9", ST_KEY_B, ST_PROVIDER))

    def ch_inventory(edges, gaps=(), backend="kernel", modules=ch_modules):
        document = good_inventory(
            edges, gaps, backend=backend,
            fallback="anchor_not_installed" if backend == "kernel" else None,
            modules=modules)
        shas = {"m8": ch_lower_sha, "m9": ch_upper_sha}
        for module in document["modules"]:
            if module["id"] in shas:
                module["identity"]["sha256"] = shas[module["id"]]
        return document

    def good_changed_profile(iters_s=250, iters_f=100):
        lower = {"dev": [0, 140], "ino": 100, "sha256": ch_lower_sha}
        upper = {"dev": [0, 140], "ino": 100, "sha256": ch_upper_sha}
        functions = []
        for name in sorted(LEDGER_FUNCTIONS):
            functions.append({"names": [name], "calls": iters_s, "errors": 0,
                              "module": dict(lower), "module_ambiguous": False})
            functions.append({"names": [name], "calls": iters_f, "errors": 0,
                              "module": dict(upper), "module_ambiguous": False})
        functions.append({"calls": 0, "errors": 0, "names": ["C_Login"],
                          "module": None})
        return {
            "capture": {"scope": "cgroup",
                        "modules": [{"path": ST_PROVIDER, **lower},
                                    {"path": ST_PROVIDER, **upper}]},
            "evidence": {
                "discovery": [{"path": ST_PROVIDER, **lower,
                               "build_id": "bd", "layer": "pre_copy_up"},
                              {"path": ST_PROVIDER, **upper,
                               "build_id": "bd"}],
                "attached_probes": 136,
                "event_loss": 0,
                "in_flight_at_end": 0,
                "verdict_detail": "attribution_only",
                "pid_namespace": {"observer": "initial",
                                  "kernel_pids": "initial",
                                  "proc_pids": "observer"},
                "gap_classes": {"observation": {"causes": [],
                                                "status": "exact"}},
            },
            "functions": functions,
        }

    def good_changed():
        return {
            "kernel": ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")]),
            "userspace": good_gap_only(102, 104),
            "profile": good_changed_profile(),
            "pid_b_pre": 102,
            "pid_b2": 104,
            "iters_s": 250,
            "iters_f": 100,
            "run_note": ch_note,
            "facts_text": ch_facts,
        }

    def mutate_changed(label, **overrides):
        inputs = good_changed()
        inputs.update(overrides)
        refuses(label, lambda: copy_up_changed(**inputs))

    healthy_changed = copy_up_changed(**good_changed())
    assert healthy_changed["check"] == "copy-up-changed"
    assert healthy_changed["lower_module"]["sha256"] == ch_lower_sha
    assert healthy_changed["upper_module"]["sha256"] == ch_upper_sha
    assert healthy_changed["lower_stack_b"] == 3
    assert "edge=lower-module mapped" in healthy_changed["stale_caller"]
    assert changed_caller_line(102) == \
        ("D1-changed cell=D1-changed copy-up-stale-caller resolved: pid=102 "
         "edge=lower-module mapped (stale ranges joined the witness-proven "
         "lower file; the upper copy is its own module; no gap)")
    mutate_changed("changed empty facts", facts_text="  \n")
    mutate_changed("changed facts without the upper sha",
                   facts_text="stat-b-pre=140:100 sha-b-pre=abc "
                              "upper-stat-b=51:200 lower-stack-b=3\n")
    mutate_changed("changed single lower layer",
                   facts_text=ch_facts.replace("lower-stack-b=3",
                                               "lower-stack-b=1"))
    mutate_changed("changed copy-up kept the inode",
                   facts_text=ch_facts.replace("upper-stat-b=51:200",
                                               "upper-stat-b=140:100"))
    mutate_changed("changed copy-up kept the bytes",
                   facts_text=ch_facts.replace(ch_upper_sha, ch_lower_sha))
    mutate_changed("changed equal ledgers", iters_s=100)
    mutate_changed("changed kernel leg with userspace identity",
                   kernel=ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")],
                                       backend="userspace"))
    unknown_fallback = ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")])
    unknown_fallback["observation"]["identity"]["fallback"] = "bogus_label"
    mutate_changed("changed kernel run with unknown fallback",
                   kernel=unknown_fallback)
    drifted_user = good_gap_only(102, 104)
    drifted_user["pid_namespace"]["observer"] = "other"
    mutate_changed("changed userspace observer drift", userspace=drifted_user)
    mutate_changed("changed single kernel module",
                   kernel=ch_inventory([st_edge(102, "m8"),
                                        st_edge(104, "m8")],
                                       modules=(("m8", ST_KEY_B, ST_PROVIDER),)))
    both_lower = ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")])
    for module in both_lower["modules"]:
        module["identity"]["sha256"] = ch_lower_sha
    mutate_changed("changed upper identity missing", kernel=both_lower)
    off_key = ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")],
                           modules=(("m8", (0, 141, 100), ST_PROVIDER),
                                    ("m9", ST_KEY_B, ST_PROVIDER)))
    mutate_changed("changed lower module off B's pre key", kernel=off_key)
    mutate_changed("changed B2 without an edge",
                   kernel=ch_inventory([st_edge(102, "m8")]))
    mutate_changed("changed mappers swapped",
                   kernel=ch_inventory([st_edge(102, "m9"),
                                        st_edge(104, "m8")]))
    mutate_changed("changed B-pre edge not deep_scan",
                   kernel=ch_inventory([st_edge(102, "m8", evidence="maps_match"),
                                        st_edge(104, "m9")]))
    mutate_changed("changed B2 admitted yet still gapped",
                   kernel=ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")],
                                       [(ST_PROVIDER, ST_STALE_GAP, 104)]))
    mutate_changed("changed kernel identity loss",
                   kernel=ch_inventory([st_edge(102, "m8"), st_edge(104, "m9")],
                                       [("x", "identity_mismatch: stale",
                                         None)]))
    mutate_changed("changed userspace leg edged the provider",
                   userspace=ch_inventory([st_edge(102, "m8")],
                                          [st_unproven_gap(104)],
                                          backend="userspace",
                                          modules=(("m8", ST_KEY_B,
                                                    ST_PROVIDER),)))
    mutate_changed("changed run note without the disclosure",
                   run_note="run log: no disclosure here")
    mutate_changed("changed run note without the marker token",
                   run_note=ch_note.replace("pre_copy_up", "layer"))
    single_capture = good_changed_profile()
    single_capture["capture"]["modules"] = single_capture["capture"]["modules"][:1]
    mutate_changed("changed profile single capture row",
                   profile=single_capture)
    drifted_capture = good_changed_profile()
    drifted_capture["capture"]["modules"][1]["sha256"] = "c" * 64
    mutate_changed("changed profile capture identity drift",
                   profile=drifted_capture)
    single_discovery = good_changed_profile()
    single_discovery["evidence"]["discovery"] = \
        single_discovery["evidence"]["discovery"][:1]
    mutate_changed("changed profile single discovery row",
                   profile=single_discovery)
    unmarked = good_changed_profile()
    del unmarked["evidence"]["discovery"][0]["layer"]
    mutate_changed("changed profile lower row unmarked", profile=unmarked)
    marked_upper = good_changed_profile()
    marked_upper["evidence"]["discovery"][1]["layer"] = "pre_copy_up"
    mutate_changed("changed profile marker off the lower row",
                   profile=marked_upper)
    dropped_fresh = good_changed_profile()
    dropped_fresh["functions"] = [
        row for row in dropped_fresh["functions"]
        if row.get("module", {}) is None
        or row["module"]["sha256"] == ch_lower_sha
        or row.get("names") != ["C_GenerateRandom"]]
    mutate_changed("changed profile fresh row dropped", profile=dropped_fresh)
    swapped_counts = good_changed_profile(iters_s=100, iters_f=250)
    mutate_changed("changed profile counts swapped", profile=swapped_counts)
    errored = good_changed_profile()
    errored["functions"][0]["errors"] = 1
    mutate_changed("changed profile row errored", profile=errored)
    ambiguous = good_changed_profile()
    ambiguous["functions"][1]["module_ambiguous"] = True
    mutate_changed("changed profile module ambiguous", profile=ambiguous)
    scoped = good_changed_profile()
    scoped["capture"]["scope"] = "system"
    mutate_changed("changed profile off the cgroup scope", profile=scoped)
    drifted_profile = good_changed_profile()
    drifted_profile["evidence"]["pid_namespace"]["observer"] = "other"
    mutate_changed("changed profile observer drift", profile=drifted_profile)
    unprobed = good_changed_profile()
    unprobed["evidence"]["attached_probes"] = 0
    mutate_changed("changed profile without probes", profile=unprobed)
    lossy = good_changed_profile()
    lossy["evidence"]["event_loss"] = 1
    mutate_changed("changed profile event loss", profile=lossy)
    flying = good_changed_profile()
    flying["evidence"]["in_flight_at_end"] = 1
    mutate_changed("changed profile in-flight rows", profile=flying)
    gapped = good_changed_profile()
    gapped["evidence"]["verdict_detail"] = "concrete_gap"
    gapped["evidence"]["gap_classes"]["observation"]["causes"] = ["skipped"]
    mutate_changed("changed profile honestly lossy is not exact",
                   profile=gapped)

    mc_stamps = ("t-profile-ready=100 t-bpre-ledger=200 t-patch=300 "
                 "t-b2-ledger=400 t-profile-end=500\n")
    mc_facts = ch_facts + mc_stamps
    mc_note = ch_note + " (mid-capture: the patch landed mid-profile)"

    def good_midcapture_profile(iters_s=250):
        lower = {"dev": [0, 140], "ino": 100, "sha256": ch_lower_sha}
        functions = []
        for name in sorted(LEDGER_FUNCTIONS):
            functions.append({"names": [name], "calls": iters_s, "errors": 0,
                              "module": dict(lower), "module_ambiguous": False})
        functions.append({"calls": 0, "errors": 0, "names": ["C_Login"],
                          "module": None})
        return {
            "capture": {"scope": "cgroup",
                        "modules": [{"path": ST_PROVIDER, **lower}]},
            "evidence": {
                "discovery": [{"path": ST_PROVIDER, **lower,
                               "build_id": "bd"}],
                "attached_probes": 136,
                "event_loss": 0,
                "in_flight_at_end": 0,
                "provider_changed": True,
                "verdict_detail": "concrete_gap",
                "pid_namespace": {"observer": "initial",
                                  "kernel_pids": "initial",
                                  "proc_pids": "observer"},
                "gap_classes": {"observation": {
                    "causes": ["skipped", "provider_changed",
                               "pid_descendant_gaps"],
                    "status": "lossy"}},
            },
            "functions": functions,
        }

    def good_midcapture():
        inputs = good_changed()
        inputs["facts_text"] = mc_facts
        inputs["run_note"] = mc_note
        inputs["profile"] = good_midcapture_profile()
        return inputs

    def mutate_midcapture(label, **overrides):
        inputs = good_midcapture()
        inputs.update(overrides)
        refuses(label, lambda: copy_up_midcapture(**inputs))

    healthy_midcapture = copy_up_midcapture(**good_midcapture())
    assert healthy_midcapture["check"] == "copy-up-midcapture"
    assert healthy_midcapture["window"]["t-patch"] == "300"
    mutate_midcapture("midcapture facts without the patch stamp",
                      facts_text=mc_facts.replace("t-patch=300 ", ""))
    mutate_midcapture("midcapture patch before the stale ledger",
                      facts_text=mc_facts.replace("t-patch=300", "t-patch=150"))
    mutate_midcapture("midcapture patch after the window",
                      facts_text=mc_facts.replace(
                          "t-profile-end=500", "t-profile-end=250"))
    mutate_midcapture("midcapture tied stamps",
                      facts_text=mc_facts.replace(
                          "t-b2-ledger=400", "t-b2-ledger=300"))
    mutate_midcapture("midcapture settled note without the mode",
                      run_note=ch_note)
    mutate_midcapture("midcapture mappers swapped",
                      kernel=ch_inventory([st_edge(102, "m9"),
                                           st_edge(104, "m8")]))
    mutate_midcapture("midcapture settled profile is not a mid shape",
                      profile=good_changed_profile())
    undisclosed = good_midcapture_profile()
    undisclosed["evidence"]["provider_changed"] = False
    undisclosed["evidence"]["verdict_detail"] = "attribution_only"
    undisclosed["evidence"]["gap_classes"]["observation"] = {
        "causes": [], "status": "exact"}
    mutate_midcapture("midcapture loss without the disclosure",
                      profile=undisclosed)
    fresh = good_midcapture_profile()
    fresh["functions"].append(
        {"names": ["C_GenerateRandom"], "calls": 100, "errors": 0,
         "module": {"dev": [0, 140], "ino": 100,
                    "sha256": ch_upper_sha},
         "module_ambiguous": False})
    mutate_midcapture("midcapture fresh row joined the window",
                      profile=fresh)
    short = good_midcapture_profile(iters_s=249)
    mutate_midcapture("midcapture stale row short", profile=short)
    marked = good_midcapture_profile()
    marked["evidence"]["discovery"][0]["layer"] = "pre_copy_up"
    mutate_midcapture("midcapture lower row marked", profile=marked)

    late_module = "/tmp/private/libsofthsm2.so"
    late_modules = (("m7", (0, 412, 900), ST_PROVIDER),
                    ("m8", (0, 138, 901), late_module))

    def late(edge, gaps, cov="watched_no_use", count=0, since=2000,
             first_seen=1000, owned=True, iters_l=250, iters_o=400,
             o_count=None, o_cov="counted", dup_edge=False):
        items = []
        if owned:
            items.append(st_edge(201, "m7",
                                 count=6 * 400 if o_count is None else o_count,
                                 cov=o_cov, since=1500, first_seen=1000,
                                 lossy=False))
        if edge:
            items.append(st_edge(202, "m8", count=count, cov=cov, since=since,
                                 first_seen=first_seen))
            if dup_edge:
                items.append(st_edge(202, "m8", count=count, cov=cov,
                                     since=since, first_seen=first_seen))
        return {"document": good_inventory(items, gaps, backend="kernel",
                                           fallback="below_threshold",
                                           modules=late_modules),
                "pid_o": 201, "pid_l": 202, "late_module": late_module,
                "iters_l": iters_l, "iters_o": iters_o}

    assert late_reported(**late(True, []))["late"] == "unwatched-prefix"
    assert late_reported(**late(True, [], cov="counted", count=9))["late"] == \
        "unwatched-prefix"
    assert late_reported(**late(True, [(late_module, "first seen after admission", 202)],
                                   since=1000))["late"] == "edge-with-gap"
    assert late_reported(**late(False, [("maps attribution", "past the cap", 202)]))["late"] \
        == "no-edge-with-gap"

    def mutate_late(label, **inputs):
        refuses(label, lambda: late_reported(**inputs))

    mutate_late("O missing edge",
                **late(True, [], owned=False))
    o_gap = good_inventory([st_edge(201, "m7", count=6 * 400, cov="counted",
                           since=1500, first_seen=1000, lossy=False),
                      st_edge(202, "m8")],
                           [(late_module, "r", 202), ("x", "y", 201)],
                           backend="kernel", fallback="below_threshold",
                           modules=late_modules)
    mutate_late("O not gap-free",
                document=o_gap, pid_o=201, pid_l=202, late_module=late_module,
                iters_l=250, iters_o=400)
    absent = good_inventory([st_edge(201, "m7")], backend="kernel",
                            fallback="below_threshold", modules=late_modules)
    absent["callers"] = [c for c in absent["callers"] if c["pid"] != 202]
    mutate_late("L absent silently zero",
                document=absent, pid_o=201, pid_l=202, late_module=late_module,
                iters_l=250, iters_o=400)
    mutate_late("L no edge no gap",
                **late(False, []))
    mutate_late("L edge no gap and no prefix",
                **late(True, [], since=1000))
    mutate_late("L since rewritten to first_seen",
                **late(True, [], since=500))
    mutate_late("L unknown gap subject",
                **late(False, [("frobnicate", "r", 202)]))
    mutate_late("L gap about an unrelated .so",
                **late(False, [("/usr/lib/libevil.so", "r", 202)]))
    mutate_late("L gap about an unrelated device",
                **late(False, [("device 0:999 inode 1", "r", 202)]))
    mutate_late("L gap about another pid's /proc mem",
                **late(False, [("/proc/999/mem", "r", 202)]))
    assert late_reported(**late(
        False, [("device 0:138 inode 901",
                 "module first observed after admission", 202)]))["late"] == \
        "no-edge-with-gap"
    assert late_reported(**late(
        False, [("/proc/202/mem",
                 "module first observed after admission", 202)]))["late"] == \
        "no-edge-with-gap"
    assert late_reported(**late(
        False, [("device 0:138 inode 901",
                 "module first observed after admission", None)]))["late"] == \
        "no-edge-with-gap"
    assert late_reported(**late(
        False, [("/proc/202/mem",
                 "module first observed after admission", None)]))["late"] == \
        "no-edge-with-gap"
    mutate_late("O edge short of its ledger",
                **late(True, [(late_module, "r", 202)], o_count=6 * 400 - 1))
    mutate_late("O edge not counted",
                **late(True, [(late_module, "r", 202)], o_cov="watched_no_use"))
    mutate_late("duplicate L late edge",
                **late(True, [(late_module, "r", 202)], dup_edge=True))
    stripped = good_inventory([st_edge(201, "m7", count=6 * 400, cov="counted",
                              since=1500, first_seen=1000, lossy=False),
                      st_edge(202, "m8")],
                              [(late_module, "r", 202)], backend="kernel",
                              fallback="below_threshold", modules=late_modules)
    stripped["gaps"] = []
    mutate_late("stripped-gap control",
                document=stripped, pid_o=201, pid_l=202, late_module=late_module,
                iters_l=250, iters_o=400)
    mutate_late("nested observer",
                document=good_inventory([st_edge(201, "m7", count=6 * 400, cov="counted",
                                        since=1500, first_seen=1000, lossy=False),
                                        st_edge(202, "m8")],
                                        [(late_module, "r", 202)],
                                        observer="nested", backend="kernel",
                                        fallback="below_threshold",
                                        modules=late_modules),
                pid_o=201, pid_l=202, late_module=late_module, iters_l=250,
                iters_o=400)
    mutate_late("L entries above its ledger",
                **late(True, [], cov="counted", count=6 * 250 + 1))
    mutate_late("L gap-branch edge above its ledger",
                **late(True, [(late_module, "r", 202)], cov="counted",
                       count=6 * 250 + 1))
    mutate_late("L gap-branch edge with a bogus status",
                **late(True, [(late_module, "r", 202)], cov="frobnicate",
                       count=5))
    mutate_late("L counted with zero entries",
                **late(True, [], cov="counted", count=0))
    mutate_late("L watched_no_use with entries",
                **late(True, [], cov="watched_no_use", count=3))
    for subject, citation in ALLOWED_LATE_SUBJECTS.items():
        assert citation.startswith("src/") and ":" in citation, subject
    assert len(ALLOWED_LATE_SUBJECTS) >= 8
    print("container-cells oracle mutations rejected: OK")


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        epilog="controller reruns (dev host; the drivers run these oracle "
               "commands internally):\n"
               "  python3 -I scripts/container-cells-oracle.py copy-up --lane B \\\n"
               "      --pre-kernel $WORK/d1-pre-kernel.json "
               "--pre-userspace $WORK/d1-pre-userspace.json \\\n"
               "      --span-kernel $WORK/d1-span-kernel.json "
               "--span-userspace $WORK/d1-span-userspace.json \\\n"
               "      --fresh-kernel $WORK/d1-fresh-kernel.json "
               "--fresh-userspace $WORK/d1-fresh-userspace.json \\\n"
               "      --pre-profile-a $WORK/d1-pre-a.json "
               "--pre-profile-b $WORK/d1-pre-b.json \\\n"
               "      --post-profile-b $WORK/d1-post-b.json "
               "--span-profile $WORK/d1-span-b.json \\\n"
               "      --pid-a $PID_A --pid-b-pre $PID_B_PRE "
               "--pid-b-span $PID_B2 --pid-b-post $PID_B_POST \\\n"
               "      --iters-a 400 --iters-b 250 "
               "--iters-b2 1 "
               "--facts-log $WORK/facts.log\n"
               "  python3 -I scripts/container-cells-oracle.py late-reported "
               "$WORK/n4.json \\\n"
               "      --pid-o $PID_O --pid-l $PID_L "
               "--late-module /tmp/private/libsofthsm2.so --iters-l 250 --iters-o 400",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true")
    sub = parser.add_subparsers(dest="command")
    copy_parser = sub.add_parser("copy-up")
    copy_parser.add_argument("--pre-kernel", required=True)
    copy_parser.add_argument("--pre-userspace", required=True)
    copy_parser.add_argument("--span-kernel", required=True)
    copy_parser.add_argument("--span-userspace", required=True)
    copy_parser.add_argument("--fresh-kernel", required=True)
    copy_parser.add_argument("--fresh-userspace", required=True)
    copy_parser.add_argument("--pre-profile-a", required=True)
    copy_parser.add_argument("--pre-profile-b", required=True)
    copy_parser.add_argument("--post-profile-b", required=True)
    copy_parser.add_argument("--span-profile", required=True)
    copy_parser.add_argument("--pid-a", type=int, required=True)
    copy_parser.add_argument("--pid-b-pre", type=int, required=True)
    copy_parser.add_argument("--pid-b-span", type=int, required=True)
    copy_parser.add_argument("--pid-b-post", type=int, required=True)
    copy_parser.add_argument("--iters-a", type=int, required=True)
    copy_parser.add_argument("--iters-b", type=int, required=True)
    copy_parser.add_argument("--iters-b2", type=int, required=True)
    copy_parser.add_argument("--lane", required=True)
    copy_parser.add_argument("--facts-log", required=True)
    copy_parser.add_argument("--b-pre-round2-pid", type=int, required=True)
    copy_parser.add_argument("--module-suffix", default=PROVIDER)
    changed_parser = sub.add_parser("copy-up-changed")
    changed_parser.add_argument("--kernel", required=True)
    changed_parser.add_argument("--userspace", required=True)
    changed_parser.add_argument("--profile", required=True)
    changed_parser.add_argument("--pid-b-pre", type=int, required=True)
    changed_parser.add_argument("--pid-b2", type=int, required=True)
    changed_parser.add_argument("--iters-s", type=int, required=True)
    changed_parser.add_argument("--iters-f", type=int, required=True)
    changed_parser.add_argument("--run-note", required=True)
    changed_parser.add_argument("--facts-log", required=True)
    changed_parser.add_argument("--module-suffix", default=PROVIDER)
    midcapture_parser = sub.add_parser("copy-up-midcapture")
    midcapture_parser.add_argument("--kernel", required=True)
    midcapture_parser.add_argument("--userspace", required=True)
    midcapture_parser.add_argument("--profile", required=True)
    midcapture_parser.add_argument("--pid-b-pre", type=int, required=True)
    midcapture_parser.add_argument("--pid-b2", type=int, required=True)
    midcapture_parser.add_argument("--iters-s", type=int, required=True)
    midcapture_parser.add_argument("--iters-f", type=int, required=True)
    midcapture_parser.add_argument("--run-note", required=True)
    midcapture_parser.add_argument("--facts-log", required=True)
    midcapture_parser.add_argument("--module-suffix", default=PROVIDER)
    late_parser = sub.add_parser("late-reported")
    late_parser.add_argument("file")
    late_parser.add_argument("--pid-o", type=int, required=True)
    late_parser.add_argument("--pid-l", type=int, required=True)
    late_parser.add_argument("--late-module", required=True)
    late_parser.add_argument("--iters-l", type=int, required=True)
    late_parser.add_argument("--iters-o", type=int, required=True)
    late_parser.add_argument("--module-suffix", default=PROVIDER)
    options = parser.parse_args(argv)
    if options.self_test:
        self_test()
        return
    if options.command == "copy-up":
        def load(path):
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

        facts = open(options.facts_log, encoding="utf-8").read()
        result = copy_up(load(options.pre_kernel), load(options.pre_userspace),
                         load(options.span_kernel), load(options.span_userspace),
                         load(options.fresh_kernel), load(options.fresh_userspace),
                         load(options.pre_profile_a), load(options.pre_profile_b),
                         load(options.post_profile_b), options.pid_a, options.pid_b_pre,
                         options.pid_b_span, options.pid_b_post, options.iters_a,
                         options.iters_b, options.iters_b2, options.lane, facts,
                         options.b_pre_round2_pid,
                         options.module_suffix,
                         span_profile=load(options.span_profile))
        print(json.dumps(result, sort_keys=True))
    elif options.command == "copy-up-changed":
        def load(path):
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

        with open(options.run_note, encoding="utf-8") as handle:
            note = handle.read()
        facts = open(options.facts_log, encoding="utf-8").read()
        result = copy_up_changed(load(options.kernel), load(options.userspace),
                                 load(options.profile), options.pid_b_pre,
                                 options.pid_b2, options.iters_s,
                                 options.iters_f, note, facts,
                                 options.module_suffix)
        print(json.dumps(result, sort_keys=True))
        print(changed_caller_line(options.pid_b_pre), file=sys.stderr)
    elif options.command == "copy-up-midcapture":
        def load(path):
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

        with open(options.run_note, encoding="utf-8") as handle:
            note = handle.read()
        facts = open(options.facts_log, encoding="utf-8").read()
        result = copy_up_midcapture(load(options.kernel), load(options.userspace),
                                    load(options.profile), options.pid_b_pre,
                                    options.pid_b2, options.iters_s,
                                    options.iters_f, note, facts,
                                    options.module_suffix)
        print(json.dumps(result, sort_keys=True))
        print(changed_caller_line(options.pid_b_pre), file=sys.stderr)
    elif options.command == "late-reported":
        with open(options.file, encoding="utf-8") as handle:
            document = json.load(handle)
        result = late_reported(document, options.pid_o, options.pid_l,
                               options.late_module, options.iters_l,
                               options.iters_o, options.module_suffix)
        print(json.dumps(result, sort_keys=True))
        print(boundary_line(result["boundary"]["unwatched_ns"],
                            result["boundary"]["entries"]),
              file=sys.stderr)
    else:
        parser.print_usage(sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
