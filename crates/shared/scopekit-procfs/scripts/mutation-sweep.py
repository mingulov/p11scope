#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep for the CALLERS.md closure check (fix round 6).

Each mutant must make `scripts/check-callers.py` fail (red), except
batch Q (documented-equivalent mutants: must stay green). Batches
F1/R3/G/T/T12/DUP mutate CALLERS.md or the checker in the working
tree (backup/restore, verified); batch S adds unrowed reads to a
throwaway worktree from a clean HEAD (the committed candidate) and
expects exactly the new MISSING rows. Fix-5 delta batches: D1/D2 (syn
resolution: resolved/api tables, shadow skip, opaque loop, wrapper
table, held pins, devtools allowlist, type filter, R3 mapping; split
because table drops mask logic mutants), M (MIRRORS.toml resolution),
S2 (unrowed UFCS/alias/canonicalize/opaque/unresolved/ambiguous reads
plus the §6a wrapper-body staleness mutant), C (cargo: the #1
invalid-bound refusal on both sides). Fix-6 delta batches: D1F (every
new rowed-table entry with sites), A (every LIBC_NONFS_ALLOW entry,
generated from the table so future pins are covered), D2F/D2G
(new selecting positions; split by shared flaggable caller), Q
(selecting positions whose flagging is behaviorally silent: must
stay green, so a future caller that makes them matter goes red),
S2 gains top-level B2.5/position probes plus the shared-sibling
visibility probe, E (--emit-records fails closed on broken facts).
(Batch A and the SIG batch retired with the exemption tables.)
Fix-9 delta batches: D1F9 (one RESOLVED_API drop per round-9 pin,
kinds read from the checker so future pins only extend the key
list), AT (test_context inversions: record gate, macro gate,
unlisted-libc judge gate), S2 gains Devin-shape attribution probes
(cfg(test) unsafe fn silent; product after a cfg(test) macro item
and after a macro item surface; nix rows nix-unknown+unlisted).
Checker batches replay one dumped facts run (`--dump-facts` at
baseline); src batches extract fresh in their worktree (mutants
touch product sources). Run:
`python3 -I scripts/mutation-sweep.py` (full);
`python3 -I scripts/mutation-sweep.py --delta-only` (fix-5+fix-6
deltas: baseline+dump, D, D1F, D2F, D2G, Q, M, S2, E, C);
`--skip-src` skips batch S on a dirty tree. Exit 0 iff every mutant
is red.
Round-1 additions: M gains MIRRORS identity mutants (M08 port-file
relocation, M09 wrong-file relocation, M10 old-hash flip, M11 kind
drift, M12 copy content drift); O is the oracle-pin batch (wrong
file, bad line, non-canonical form); T gains the §6a port-table
drop (T16) and a DEVTOOLS count drift (T17). `--only=A,B:i-j,C`
runs selected batches (Q/C support `i-j` slices; one checker run
per slice element for Q, per mutant for C). `--facts=PATH` reuses
a dumped facts run for replay batches (the baseline green check
still runs). Oracle-pin mutants touch lane tests, which replay
soundly only when the edit preserves line counts (asserted).
`--scratch-copy` runs src batches (S/S2) in a `git archive` export
instead of a git worktree: no worktree or branch is created, and
§0 hygiene passes vacuously in the export (the MISSING/marker
assertions are the signal). Export P11_CALL_EXTRACT so the scratch
run reuses the prebuilt extractor instead of a nested cargo build.
`--scratch-dir=PATH` plants and runs in a beforehand export (made
with `git archive HEAD | tar -x -C PATH`) and leaves it behind, so
the export and the run fit separate bounded calls.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LANE = "crates/shared/scopekit-procfs"
CALLERS = f"{LANE}/CALLERS.md"
CHECKER = f"{LANE}/scripts/check-callers.py"
MIRRORS = f"{LANE}/MIRRORS.toml"
ORACLE_TESTS = tuple(f"{LANE}/tests/differential_{n}.rs" for n in (
    "maps", "metered", "misc", "mountinfo", "stat", "status"))
PROBE_ORACLE = f"{LANE}/src/maps_read.rs"
REPLAY_FILES = (CALLERS, MIRRORS, CHECKER) + ORACLE_TESTS + (PROBE_ORACLE,)
FACTS = None
SCRATCH_COPY = False
SCRATCH_DIR = None


def root():
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True, timeout=120,
    )
    return out.stdout.strip()


def run_checker(cwd, facts=None, dump=None):
    argv = ["python3", "-I", os.path.join(cwd, CHECKER)]
    if facts is not None:
        argv += ["--facts", facts]
    if dump is not None:
        argv += ["--dump-facts", dump]
    argv.append(cwd)
    out = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                         timeout=1500)
    return out.returncode, out.stdout + out.stderr


def run_emit(cwd, facts):
    argv = ["python3", "-I", os.path.join(cwd, CHECKER),
           "--emit-mirror-gaps", "--facts", facts, cwd]
    out = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                         timeout=1500)
    return out.returncode, out.stdout + out.stderr


def mirror_gaps(out):
    """Strict-schema gap records from an `--emit-mirror-gaps` run."""
    gaps = sorted(ln for ln in out.splitlines()
                  if ln.startswith("MIRROR-GAP\t"))
    for ln in gaps:
        f = ln.split("\t")
        kind = f[1] if len(f) > 1 else ""
        if kind in ("dup-old", "dup-copy"):
            assert len(f) == 6, f"bad {kind} record: {ln!r}"
            int(f[2])
            int(f[3])
        elif kind == "unrowed":
            assert len(f) == 6, f"bad unrowed record: {ln!r}"
        elif kind == "rowed-underived":
            assert len(f) == 7, f"bad rowed-underived record: {ln!r}"
            int(f[2])
        else:
            raise AssertionError(f"unknown gap kind: {ln!r}")
    return gaps


def apply(path, old, new, count=1):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    found = text.count(old)
    assert found == count, f"{path}: pattern {found}x, want {count}x: {old[:70]!r}"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.replace(old, new))


BACKUP_DIR = os.path.join(tempfile.gettempdir(), "mutsweep-backup")
BACKUP_META = os.path.join(BACKUP_DIR, "HEAD")


def backup_head(cwd):
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=cwd, capture_output=True, text=True,
        timeout=120)
    return out.stdout.strip()


def batch(name, mutants, cwd):
    """mutants: (id, path-rel, old, new, [markers]). One checker run.

    Replays the dumped facts when FACTS is set (delta mode): sound
    because these mutants touch only the checker, CALLERS.md,
    MIRRORS.toml and lane oracle files, never product sources
    (asserted by construction: every mutant path is allowlisted).
    Oracle-file mutants must preserve line counts (asserted after
    apply): extractor spans in the replayed facts stay valid only
    then. Src batches extract fresh in their own worktree.
    """
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(BACKUP_META, "w", encoding="utf-8") as fh:
        fh.write(backup_head(cwd))
    backups = {}
    for _id, rel, _o, _n, _m in mutants:
        assert rel.startswith(LANE + "/scripts/") or rel in REPLAY_FILES, \
            f"batch {name}: {_id} touches {rel} (facts replay unsound?)"
        p = os.path.join(cwd, rel)
        if p not in backups:
            with open(p, encoding="utf-8") as fh:
                backups[p] = fh.read()
            with open(os.path.join(BACKUP_DIR, rel.replace("/", "_")),
                      "w", encoding="utf-8") as fh:
                fh.write(backups[p])
    try:
        for _id, rel, old, new, _markers in mutants:
            apply(os.path.join(cwd, rel), old, new)
        for p, text in backups.items():
            rel = os.path.relpath(p, cwd)
            if rel in ORACLE_TESTS or rel == PROBE_ORACLE:
                with open(p, encoding="utf-8") as fh:
                    now = fh.read()
                assert now.count("\n") == text.count("\n"), \
                    f"batch {name}: {rel} line count changed (replay unsound)"
        code, out = run_checker(cwd, facts=FACTS)
        assert code != 0, f"batch {name}: checker stayed green!"
        missing = []
        for _id, _rel, _o, _n, markers in mutants:
            for mk in markers:
                if mk not in out:
                    missing.append((_id, mk))
        assert not missing, f"batch {name}: markers absent: {missing}"
        print(f"batch {name}: {len(mutants)}/{len(mutants)} red", flush=True)
        for _id, _rel, _o, _n, markers in mutants:
            line = next(
                (ln for ln in out.splitlines() if markers[0] in ln), "(no line)")
            print(f"  {_id}: {line.strip()[:130]}", flush=True)
    finally:
        for p, text in backups.items():
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(text)
        for p, text in backups.items():
            with open(p, encoding="utf-8") as fh:
                assert fh.read() == text, f"restore failed for {p}"


F1 = [
    ("M01", CALLERS,
     "`crates/manifest/src/maps.rs:82` | `parse_maps` | `exact:parse_maps` | `maps::parse_maps`",
     "`crates/manifest/src/maps.rs:82` | `parse_maps` | `exact:parse_maps` | `stat::parse_stat`",
     ["does not match target", "`stat::parse_stat`"]),
    ("M02", CALLERS,
     "`crates/manifest/src/maps.rs:95` | `executable_file_keys` | `exact:executable_file_keys` | `maps::executable_keys`",
     "`crates/manifest/src/maps.rs:95` | `executable_file_keys` | `exact:executable_file_keys` | `maps::resolve`",
     ["parser targets only", "maps::resolve"]),
    ("M03", CALLERS,
     "`src/discovery/retained_member.rs:590` | `parse_stat` | `exact:parse_stat` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN |",
     "`src/discovery/retained_member.rs:590` | `parse_stat` | `exact:parse_stat` | product flip | - | OUT |",
     ["retained_member.rs:590", "cannot be OUT"]),
    ("M04", CALLERS,
     "`src/discovery/caller_registry/process_identity.rs:530` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     "`src/discovery/caller_registry/process_identity.rs:530` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | - | IN |",
     ["process_identity.rs:530", "needs"]),
    ("M05", CALLERS,
     "`src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     "`src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `nonexistent_test_xyz:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     ["pidns.rs:185", "not allowed"]),
    ("M06", CALLERS,
     "`src/discovery/retained_member.rs:620` | `read_relative_tgid` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN |",
     "`src/discovery/retained_member.rs:620` | `read_relative_tgid` | `exact:Tgid-strip` | `status::status_tgid` | `io_bytes_match_the_oracle_including_the_colon_rule:oracle::parse_io_bytes:procfs::parse_io_bytes` | IN |",
     ["retained_member.rs:620", "not allowed"]),
    ("M07", CALLERS,
     "`src/timing.rs:473` | `parse_statm_rss_kb` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_kb` | IN |",
     "`src/timing.rs:473` | `parse_statm_rss_kb` | `exact:parse_statm_rss_kb` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_k` | IN |",
     ["not in TABLE", "parse_statm_rss_k"]),
    ("M22", CALLERS,
     "`src/discovery/inventory_workload.rs:431` | `rss_bytes` | `call:read_to_string:literal` | `stat::parse_statm_rss_kb` | `statm_matches_the_oracle:oracle::parse_statm_rss_kb:procfs::parse_statm_rss_kb` | IN |",
     "`src/discovery/inventory_workload.rs:431` | `rss_bytes` | `call:read_to_string:literal` | `stat::parse_statm_rss_kb` | `io_bytes_match_the_oracle_including_the_colon_rule:oracle::parse_io_bytes:procfs::parse_io_bytes` | IN |",
     ["inventory_workload.rs:431", "not allowed"]),
    ("M23", CALLERS,
     "| `src/timing.rs:549` | `read_resource_sample` | `call:read_proc_file:literal` | product stat path for local read via staying wrapper; parse switches (exact row same line) | - | OUT |  |\n",
     "",
     ["MISSING", "timing.rs:549"]),
]

R3 = [
    ("M08", CALLERS,
     "`src/discovery/identity/file_proofs_identity.rs:159` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstat`",
     "`src/discovery/identity/file_proofs_identity.rs:159` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstatfs`",
     ["file_proofs_identity.rs:159", "R3"]),
    ("M09", CALLERS,
     "`src/process/metered_io.rs:500` | `<top>` | `exact:Statx-def` | `metered::Statx`",
     "`src/process/metered_io.rs:500` | `<top>` | `exact:Statx-def` | `metered::MAX_ROW_BYTES`",
     ["metered_io.rs:500", "R3"]),
    ("M10", CALLERS,
     "`src/discovery/engine.rs:4283` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN |",
     "`src/discovery/engine.rs:4283` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN |",
     ["engine.rs:4283", "not allowed"]),
    ("M11", CALLERS,
     "`src/discovery/retained_member.rs:533` | `open_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry`",
     "`src/discovery/retained_member.rs:533` | `open_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry_follow`",
     ["retained_member.rs:533", "no R3 rule"]),
    ("M12", CALLERS,
     "`src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry_dir`",
     "`src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry`",
     ["retained_member.rs:401", "R3"]),
    ("M13", CALLERS,
     "`src/discovery/scan/acquire.rs:135` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_with`",
     "`src/discovery/scan/acquire.rs:135` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with`",
     ["acquire.rs:135", "R3"]),
    ("M14", CALLERS,
     "`src/process/leader_exit.rs:525` | `read_relative_io` | `call:libc-openat:unknown` | `proc_dir::read_limited_text`",
     "`src/process/leader_exit.rs:525` | `read_relative_io` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open`",
     ["leader_exit.rs:525", "no R3 rule"]),
]

G = [
    ("M15", CALLERS,
     "`crates/manifest/src/maps.rs:82` | `parse_maps` |",
     "`crates/manifest/src/maps.rs:82` | `parse_mapz` |",
     ["maps.rs:82", "symbol mismatch"]),
    ("M16", CALLERS,
     "`src/discovery/inventory_workload.rs:431` | `rss_bytes` | `call:read_to_string:literal`",
     "`src/discovery/inventory_workload.rs:431` | `rss_bytes` | `call:read_to_string:unknown`",
     ["inventory_workload.rs:431"]),
    ("M17", CALLERS,
     "`src/timing.rs:549` | `read_resource_sample` | `call:read_proc_file:literal` | product stat path",
     "`src/timing.rs:549` | `read_resource_sample` | `call:read_proc_file:literal` | banana stat path",
     ["OUT owner 'banana'"]),
    ("M18", CALLERS,
     "`src/caller_metadata.rs:688` | `workload_label_for_cgroup_path` | `exact:cgroup-0sep` | product synthetic input",
     "`src/caller_metadata.rs:688` | `workload_label_for_cgroup_path` | `exact:cgroup-0sep` | `cgroup::cgroup_v2_path`",
     ["names a bare owner"]),
    ("M19", CALLERS,
     "`src/process/metered_io.rs:307` | `find_line` | `exact:find_line` | `metered::find_line` | - | IN |",
     "`src/process/metered_io.rs:307` | `find_line` | `exact:find_line` | `metered::find_line` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN |",
     ["parser targets only", "metered::find_line"]),
    ("M20", CALLERS,
     "`crates/shared/scopekit-procfs/src/metered.rs:196` | `open` | `call:libc-open:unknown` | `metered::MeteredFile::open`",
     "`crates/shared/scopekit-procfs/src/metered.rs:196` | `open` | `call:libc-open:unknown` | `metered::MeteredFile::directory`",
     ["scopekit-procfs/src/metered.rs:196", "must be"]),
    ("M21", CALLERS,
     "`crates/shared/scopekit-procfs/src/proc_dir.rs:85` | `open_at_root` | `call:libc-open:unknown` | `proc_dir::ProcDir::open_at_root` | - | IN |",
     "`crates/shared/scopekit-procfs/src/proc_dir.rs:85` | `open_at_root` | `call:libc-open:unknown` | product flip | - | OUT |",
     ["proc_dir.rs:85", "never OUT"]),
]

T = [
    ("T01", CHECKER,
     '    "parse_maps_matches_the_oracle": (\n        ("oracle::parse_maps", "procfs::parse_maps"),\n    ),',
     '    "parse_maps_matches_the_oracle": (\n    ),',
     # NEWS derives from TABLE, so the rows die at R1-reverse instead.
     ["parser targets only", "maps::parse_maps"]),
    ("T02", CHECKER,
     '    "parse_nspid": ((None, None, "status_fields_match_the_oracle", "oracle::parse_nspid"),),',
     "",
     ["parse_nspid", "not allowed"]),
    ("T03", CHECKER,
     '    ("metered-fstat", None, None, {"metered::fstat"}),',
     "",
     ["no R3 rule and no port anchor for `metered-fstat`"]),
    ("T04", CHECKER,
     '    "cgroup-0sep",\n',
     "",
     ["cgroup-0sep", "cannot be OUT"]),
    ("T05", CHECKER,
     '    ("src/discovery/inventory_workload.rs", 431): (\n        ("statm_matches_the_oracle", "oracle::parse_statm_rss_kb"),\n    ),',
     "",
     ["inventory_workload.rs:431", "not allowed"]),
    ("T06", CHECKER,
     '    ("crates/shared/scopekit-procfs/src/metered.rs", 196): "metered::MeteredFile::open",\n',
     "",
     ["metered.rs:196", "SELF_ROWS"]),
    ("T07", CHECKER,
     '    ("src/output.rs", "metadata_at"): "output",\n',
     "",
     ["metadata_at", "unpinned"]),
    ("T08", CHECKER,
     '        ("oracle::parse_statm_rss_kb", "procfs::parse_statm_rss_kb"),',
     '        ("oracle::parse_statm_rss_k", "procfs::parse_statm_rss_kb"),',
     ["not in TABLE", "statm_matches_the_oracle"]),
    ("T09", CHECKER,
     '    ("MountinfoBound-variant", "OneShot", "^read_mountinfo_with$", {"mountinfo::read_mountinfo_with"}),\n    ("MountinfoBound-variant", "OneShot", "^read_mountinfo_pass$", {"mountinfo::read_mountinfo_resumable_with"}),',
     '    ("MountinfoBound-variant", "OneShot", None, {"mountinfo::read_mountinfo_with"}),',
     ["acquire.rs:504", "R3"]),
    ("T10", CHECKER,
     '''    "stat-frame": (
        ("rposition", "^parse_task_state$", "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_state"),
        ("rposition", "^parse_task_start$", "byte_framers_match_the_oracle_including_non_utf8", "oracle::parse_task_start"),
        ("rfind|rsplit_once", None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::task_triple"),
    ),''',
     '''    "stat-frame": (
        (None, None, "str_parsers_match_the_oracle_on_corpus_and_generated", "oracle::task_triple"),
    ),''',
     ["pause.rs:3401", "not allowed"]),
    ("T11", CHECKER,
     '''    ("open_relative-retained", r",\\s*false\\s*\\)", None, {"proc_dir::ProcDir::open_entry"}),
    ("open_relative-retained", r",\\s*true\\s*\\)", None, {"proc_dir::ProcDir::open_entry_dir"}),
    ("open_relative-retained", r"fn\\s+open_relative", None, {"proc_dir::ProcDir::open_entry", "proc_dir::ProcDir::open_entry_dir"}),''',
     '''    ("open_relative-retained", None, None, {"proc_dir::ProcDir::open_entry"}),''',
     ["retained_member.rs:401", "R3"]),
    ("T13", CHECKER,
     "UNTABLED_READERS = {\n",
     'UNTABLED_READERS = {\n    ("src/plan.rs", "no_such_fn"): "domain",\n',
     ["no_such_fn", "stale"]),
    ("T14", CHECKER,
     '    ("call:scopekit-fstat", None, None, {"metered::fstat"}),\n',
     "",
     ["no R3 rule and no port anchor for `call:scopekit-fstat`",
      "cache.rs:1456"]),
    ("T15", CHECKER,
     '    ("call:libc-syscall-getdents64", None, "^getdents$", {"metered::MeteredFile::getdents"}),\n',
     "",
     ["no R3 rule and no port anchor for `call:libc-syscall-getdents64`",
      "metered_io.rs:263"]),
    ("T16", CHECKER,
     'PORT_WRAPPER_DEFS = frozenset({\n    ("crates/shared/scopekit-hostenv/src/fd.rs", "open_fd_count_in"),\n})',
     "PORT_WRAPPER_DEFS = frozenset()",
     ["open_fd_count_in", "ambiguous attribution"]),
    ("T17", CHECKER,
     '    ("crates/devtools/movecheck/src/fmtnorm.rs", "resolve_from", "call:is_file"): (\n        2, "probes rustfmt candidates on PATH",',
     '    ("crates/devtools/movecheck/src/fmtnorm.rs", "resolve_from", "call:is_file"): (\n        3, "probes rustfmt candidates on PATH",',
     ["count drift", "fmtnorm.rs:resolve_from"]),
]

T12 = [
    ("T12", CHECKER,
     """        if not ok and k2.startswith("call:"):
            # Port-inherit: a read inside ported fn S cites S's own
            # target (the call moves with the port). The anchor is an
            # exact IN row for the enclosing symbol whose kind is
            # `exact:S` or an `exact:S-...` label-family split.
            anchor = f"exact:{sym}"
            for _p, _l, _s, _k, _t, _tt, _d, _o, _r, _rn in site_rows:
                if _s == sym and _t == target and _d == "IN" and (
                        _k == anchor or _k.startswith(anchor + "-")):
                    ok = True
                    break
""",
     "",
     ["leader_exit.rs:525", "retained_member.rs:533", "process.rs:1591"]),
]

# D1 drops universe entries (disjoint row sets); D2 changes logic.
# Split because D01 would mask D09 (no record left to fail R3).
D1 = [
    ("D01", CHECKER,
     '    "std.fs.read_to_string": "call:read_to_string",\n',
     "",
     ["EXTRA", "read_to_string"]),
    ("D02", CHECKER,
     '    "canonicalize": ("call:canonicalize", "receiver"),\n',
     "",
     ["EXTRA", "native.rs:103"]),
    ("D05", CHECKER,
     '    "read_proc_file": ("call:read_proc_file", "path0"),\n',
     "",
     ["EXTRA", "read_proc_file"]),
]

# D1F drops every fix-6 RESOLVED_API/METHOD_API/WRAPPERS addition with
# in-tree sites (markers use the `tag:` form: several tags share a
# prefix, e.g. call:libc-fstat vs call:libc-fstatfs). Entries without
# sites (libc.statx, read_link/read_dir methods) are S2 probes instead.
D1F = [
    ("D11", CHECKER,
     '    "libc.readlinkat": "call:libc-readlinkat",\n',
     "",
     ["bad kind", "call:libc-readlinkat:"]),
    ("D12", CHECKER,
     '    "libc.faccessat": "call:libc-faccessat",\n',
     "",
     ["bad kind", "call:libc-faccessat:"]),
    ("D13", CHECKER,
     '    "libc.lstat": "call:libc-lstat",\n',
     "",
     ["bad kind", "call:libc-lstat:"]),
    ("D14", CHECKER,
     '    "libc.statfs": "call:libc-statfs",\n',
     "",
     ["bad kind", "call:libc-statfs:"]),
    ("D15", CHECKER,
     '    "libc.statvfs": "call:libc-statvfs",\n',
     "",
     ["bad kind", "call:libc-statvfs:"]),
    ("D16", CHECKER,
     '    "libc.mkdir": "call:libc-mkdir",\n',
     "",
     ["bad kind", "call:libc-mkdir:"]),
    ("D17", CHECKER,
     '    "libc.mkdirat": "call:libc-mkdirat",\n',
     "",
     ["bad kind", "call:libc-mkdirat:"]),
    ("D18", CHECKER,
     '    "libc.rmdir": "call:libc-rmdir",\n',
     "",
     ["bad kind", "call:libc-rmdir:"]),
    ("D19", CHECKER,
     '    "libc.unlinkat": "call:libc-unlinkat",\n',
     "",
     ["bad kind", "call:libc-unlinkat:"]),
    ("D20", CHECKER,
     '    "libc.renameat": "call:libc-renameat",\n',
     "",
     ["bad kind", "call:libc-renameat:"]),
    ("D21", CHECKER,
     '    "libc.linkat": "call:libc-linkat",\n',
     "",
     ["bad kind", "call:libc-linkat:"]),
    ("D22", CHECKER,
     '    "libc.mount": "call:libc-mount",\n',
     "",
     ["bad kind", "call:libc-mount:"]),
    ("D23", CHECKER,
     '    "libc.umount": "call:libc-umount",\n',
     "",
     ["bad kind", "call:libc-umount:"]),
    ("D24", CHECKER,
     '    "libc.execve": "call:libc-execve",\n',
     "",
     ["bad kind", "call:libc-execve:"]),
    ("D25", CHECKER,
     '    "libc.lgetxattr": "call:libc-lgetxattr",\n',
     "",
     ["bad kind", "call:libc-lgetxattr:"]),
    ("D26", CHECKER,
     '    "libc.fanotify_mark": "call:libc-fanotify_mark",\n',
     "",
     ["bad kind", "call:libc-fanotify_mark:"]),
    ("D27", CHECKER,
     '    "libc.fstat": "call:libc-fstat",\n',
     "",
     ["bad kind", "call:libc-fstat:"]),
    ("D28", CHECKER,
     '    "libc.fstatfs": "call:libc-fstatfs",\n',
     "",
     ["bad kind", "call:libc-fstatfs:"]),
    ("D29", CHECKER,
     '    "libc.fstatvfs": "call:libc-fstatvfs",\n',
     "",
     ["bad kind", "call:libc-fstatvfs:"]),
    ("D30", CHECKER,
     '    "libc.pread": "call:libc-pread",\n',
     "",
     ["bad kind", "call:libc-pread:"]),
    ("D31", CHECKER,
     '    "libc.lseek": "call:libc-lseek",\n',
     "",
     ["bad kind", "call:libc-lseek:"]),
    ("D32", CHECKER,
     '    "libc.readdir": "call:libc-readdir",\n',
     "",
     ["bad kind", "call:libc-readdir:"]),
    ("D33", CHECKER,
     '    "libc.closedir": "call:libc-closedir",\n',
     "",
     ["bad kind", "call:libc-closedir:"]),
    ("D34", CHECKER,
     '    "libc.dirfd": "call:libc-dirfd",\n',
     "",
     ["bad kind", "call:libc-dirfd:"]),
    ("D35", CHECKER,
     '    "libc.fchmod": "call:libc-fchmod",\n',
     "",
     ["bad kind", "call:libc-fchmod:"]),
    ("D36", CHECKER,
     '    "libc.fchown": "call:libc-fchown",\n',
     "",
     ["bad kind", "call:libc-fchown:"]),
    ("D37", CHECKER,
     '    "libc.ftruncate": "call:libc-ftruncate",\n',
     "",
     ["bad kind", "call:libc-ftruncate:"]),
    ("D38", CHECKER,
     '    "libc.syscall.SYS_openat2": "call:libc-syscall-openat2",\n',
     "",
     ["bad kind", "call:libc-syscall-openat2:"]),
    ("D39", CHECKER,
     '    "libc.syscall.SYS_statx": "call:libc-syscall-statx",\n',
     "",
     ["bad kind", "call:libc-syscall-statx:"]),
    ("D40", CHECKER,
     '    "libc.syscall.SYS_getdents64": "call:libc-syscall-getdents64",\n',
     "",
     ["bad kind", "call:libc-syscall-getdents64:"]),
    ("D41", CHECKER,
     '    "libc.syscall.SYS_renameat2": "call:libc-syscall-renameat2",\n',
     "",
     ["bad kind", "call:libc-syscall-renameat2:"]),
    ("D42", CHECKER,
     '    "exists": ("call:exists", "receiver"),\n',
     "",
     ["bad kind", "call:exists:"]),
    ("D43", CHECKER,
     '    "try_exists": ("call:try_exists", "receiver"),\n',
     "",
     ["bad kind", "call:try_exists:"]),
    ("D44", CHECKER,
     '    "is_file": ("call:is_file", "receiver"),\n',
     "",
     ["bad kind", "call:is_file:"]),
    ("D45", CHECKER,
     '    "is_dir": ("call:is_dir", "receiver"),\n',
     "",
     ["bad kind", "call:is_dir:"]),
    ("D46", CHECKER,
     '    "read_link_relative": ("call:read_link_relative", "held"),\n',
     "",
     ["bad kind", "call:read_link_relative:"]),
    ("D63", CHECKER,
     '    "libc.mmap": "call:libc-mmap",\n',
     "",
     ["bad kind", "call:libc-mmap:"]),
    ("D64", CHECKER,
     '    "libc.ioctl": "call:libc-ioctl",\n',
     "",
     ["bad kind", "call:libc-ioctl:"]),
    ("D65", CHECKER,
     '    "libc.fcntl": "call:libc-fcntl",\n',
     "",
     ["bad kind", "call:libc-fcntl:"]),
    ("D66", CHECKER,
     '    "libc.write": "call:libc-write",\n',
     "",
     ["bad kind", "call:libc-write:"]),
    ("D67", CHECKER,
     '    "libc.getpwnam_r": "call:libc-getpwnam_r",\n',
     "",
     ["bad kind", "call:libc-getpwnam_r:"]),
    ("D68", CHECKER,
     '    "libc.getpwuid_r": "call:libc-getpwuid_r",\n',
     "",
     ["bad kind", "call:libc-getpwuid_r:"]),
    ("D69", CHECKER,
     '    "libc.getgrouplist": "call:libc-getgrouplist",\n',
     "",
     ["bad kind", "call:libc-getgrouplist:"]),
    ("D70", CHECKER,
     '    "libc.syscall.SYS_bpf": "call:libc-syscall-bpf",\n',
     "",
     ["bad kind", "call:libc-syscall-bpf:"]),
    ("D79", CHECKER,
     '    "libc.read": "call:libc-read",\n',
     "",
     ["bad kind", "call:libc-read:"]),
    ("D80", CHECKER,
     '    "libc.prctl": "call:libc-prctl",\n',
     "",
     ["bad kind", "call:libc-prctl:"]),
    ("D81", CHECKER,
     '    "libc.close": "call:libc-close",\n',
     "",
     ["bad kind", "call:libc-close:"]),
    ("D82", CHECKER,
     '    "libc.dup2": "call:libc-dup2",\n',
     "",
     ["bad kind", "call:libc-dup2:"]),
    ("D83", CHECKER,
     '    "libc.poll": "call:libc-poll",\n',
     "",
     ["bad kind", "call:libc-poll:"]),
    ("D84", CHECKER,
     '    "libc.isatty": "call:libc-isatty",\n',
     "",
     ["bad kind", "call:libc-isatty:"]),
    ("D85", CHECKER,
     '    "libc.tcgetattr": "call:libc-tcgetattr",\n',
     "",
     ["bad kind", "call:libc-tcgetattr:"]),
    ("D86", CHECKER,
     '    "libc.tcsetattr": "call:libc-tcsetattr",\n',
     "",
     ["bad kind", "call:libc-tcsetattr:"]),
    ("D87", CHECKER,
     '    "libc.send": "call:libc-send",\n',
     "",
     ["bad kind", "call:libc-send:"]),
    ("D88", CHECKER,
     '    "libc.getsockopt": "call:libc-getsockopt",\n',
     "",
     ["bad kind", "call:libc-getsockopt:"]),
    ("D89", CHECKER,
     '    "libc.syscall.SYS_prctl": "call:libc-syscall-prctl",\n',
     "",
     ["bad kind", "call:libc-syscall-prctl:"]),
    ("D90", CHECKER,
     '    "libc.syscall.SYS_seccomp": "call:libc-syscall-seccomp",\n',
     "",
     ["bad kind", "call:libc-syscall-seccomp:"]),
    ("D91", CHECKER,
     '    "libc.syscall.SYS_close_range": "call:libc-syscall-close_range",\n',
     "",
     ["bad kind", "call:libc-syscall-close_range:"]),
    ("D92", CHECKER,
     '    "libc.syscall.SYS_pidfd_send_signal": "call:libc-syscall-pidfd_send_signal",\n',
     "",
     ["bad kind", "call:libc-syscall-pidfd_send_signal:"]),
    ("D93", CHECKER,
     '    "libc.syscall.SYS_LANDLOCK_ADD_RULE": "call:libc-syscall-landlock_add_rule",\n',
     "",
     ["bad kind", "call:libc-syscall-landlock_add_rule:"]),
    ("D94", CHECKER,
     '    "libc.syscall.SYS_LANDLOCK_RESTRICT_SELF": "call:libc-syscall-landlock_restrict_self",\n',
     "",
     ["bad kind", "call:libc-syscall-landlock_restrict_self:"]),
]

# Round-9 pins: every RESOLVED_API key added with the exemption
# deletion (each also carries an API_SELECTING frozenset()).
D1F9_KEYS = (
    "libc.WEXITSTATUS",
    "libc.WIFEXITED",
    "libc.WIFSIGNALED",
    "libc.WTERMSIG",
    "libc.__errno_location",
    "libc._exit",
    "libc.c_long.from",
    "libc.clock_gettime",
    "libc.fanotify_init",
    "libc.fork",
    "libc.getegid",
    "libc.geteuid",
    "libc.getgroups",
    "libc.getppid",
    "libc.getrandom",
    "libc.getresgid",
    "libc.getresuid",
    "libc.getrlimit",
    "libc.kill",
    "libc.major",
    "libc.makedev",
    "libc.malloc_trim",
    "libc.mallopt",
    "libc.minor",
    "libc.munmap",
    "libc.off_t.try_from",
    "libc.pause",
    "libc.pid_t.try_from",
    "libc.pipe",
    "libc.pipe2",
    "libc.setfsgid",
    "libc.setfsuid",
    "libc.setgroups",
    "libc.setresgid",
    "libc.setresuid",
    "libc.setrlimit",
    "libc.setsid",
    "libc.sigaction",
    "libc.signal",
    "libc.syscall.SYS_LANDLOCK_CREATE_RULESET",
    "libc.syscall.SYS_capget",
    "libc.syscall.SYS_capset",
    "libc.syscall.SYS_getgroups",
    "libc.syscall.SYS_getresgid",
    "libc.syscall.SYS_getresuid",
    "libc.syscall.SYS_gettid",
    "libc.syscall.SYS_membarrier",
    "libc.syscall.SYS_pidfd_open",
    "libc.syscall.SYS_prlimit64",
    "libc.syscall.SYS_setgroups",
    "libc.syscall.SYS_setresgid",
    "libc.syscall.SYS_setresuid",
    "libc.syscall.SYS_tgkill",
    "libc.sysconf",
    "libc.waitid",
    "libc.waitpid",
)


def d1f9_mutants(cwd):
    """One RESOLVED_API drop per round-9 pin. Kinds are read from
    the checker, so the old-strings stay exact; each drop must
    surface both the judge line and the row-kind line."""
    text = open(os.path.join(cwd, CHECKER), encoding="utf-8").read()
    m = re.search(r"RESOLVED_API\s*=\s*\{(.*?)\n\}", text, re.S)
    kinds = dict(re.findall(r'^    "([^"]+)": "([^"]+)",$', m.group(1), re.M))
    assert set(D1F9_KEYS) <= set(kinds), "round-9 pin missing from RESOLVED_API"
    mutants = []
    for i, key in enumerate(D1F9_KEYS):
        kind = kinds[key]
        mutants.append(
            (f"D9{i:02d}", CHECKER,
             f'    "{key}": "{kind}",\n',
             "",
             [f"unlisted libc call {key} at", f"{kind}:"]))
    return mutants


# Round-9 attribution plumbing: invert each test_context gate. AT1
# drops every product syn record (rows lose records) and admits
# every test-context one (MISSING); AT2 drops product macro
# records (opaque rows go EXTRA); AT3 turns the unlisted-libc
# judge onto test-context sites.
AT = [
    ("AT1", CHECKER,
     '                if is_test_file(path) or call.get("test_context") is True:',
     '                if is_test_file(path) or call.get("test_context") is False:',
     ["MISSING row for crates/shared/scopekit-uprobe-multi/src/lib.rs:1074",
      "has no call record"]),
    ("AT2", CHECKER,
     '                if is_test_file(path) or mac.get("test_context") is True:',
     '                if is_test_file(path) or mac.get("test_context") is False:',
     ["EXTRA row with no in-tree hit", "call:opaque:unknown"]),
    ("AT3", CHECKER,
     '                    if is_test_file(_path) or c.get("test_context") is True:\n'
     '                        continue\n'
     '                    fail(f"unlisted libc call {dotted} at "',
     '                    if is_test_file(_path) or c.get("test_context") is False:\n'
     '                        continue\n'
     '                    fail(f"unlisted libc call {dotted} at "',
     ["unlisted libc call libc.mprotect at crates/discover/src/discover.rs:2549",
      "unlisted libc call libc.unshare at src/inspect_system.rs:1463"]),
]

D2 = [
    ("D03", CHECKER,
     '        if call.get("resolution") == "shadowed":\n'
     '            return None  # locally bound, no import/glob: proven non-API\n',
     "",
     ["MISSING", "call:unresolved"]),
    ("D04", CHECKER,
     "                if not (idents & (API_FINALS | frozenset(WRAPPERS))):\n"
     "                    continue\n",
     "                if True:\n"
     "                    continue\n",
     ["EXTRA", "call:opaque"]),
    # D06 retired: libc.read rows in RESOLVED_API now (signature
    # rule), so the STD_HELD_API drop has no old-string; D79 (drop),
    # 17 rows, and D95 (position) carry its killing power.
    ("D07", CHECKER,
     '    ("crates/devtools/call-extract/src/extract.rs", "extract_file", "call:read"): (\n'
     '        1, "reads argv-given source files only",\n'
     "    ),\n",
     "",
     ["new devtools read", "extract.rs"]),
    ("D08", CHECKER,
     "    return name\n",
     "    return None\n",
     ["ensure_filesystem", "stale"]),
    ("D09", CHECKER,
     '    ("call:read_to_string", None, "^mapping_file_key$", {"mountinfo::read_mountinfo"}),',
     '    ("call:read_to_string", None, "^nomatch_zz$", {"mountinfo::read_mountinfo"}),',
     ["identity.rs:152", "no R3 rule"]),
    ("D10", CHECKER,
     '    "libc.openat", "libc.fstatat",\n',
     '    "libc.openat",\n',
     ["image_query.rs::confirm", "stale"]),
]

# D2F changes fix-6 selecting positions (each mutant must move a pin).
D2F = [
    ("D50", CHECKER,
     '    "libc.syscall.SYS_openat2", "libc.syscall.SYS_statx",\n',
     '    "libc.syscall.SYS_statx",\n',
     ["stale UNTABLED_READERS pin", "openat2_directory"]),
    ("D51", CHECKER,
     '    "libc.mount": frozenset({0, 1}),\n',
     "",
     ["stale UNTABLED_READERS pin", "mount_bpffs"]),
    ("D52", CHECKER,
     '    "libc.fstat": frozenset(),\n',
     '    "libc.fstat": frozenset({0}),\n',
     ["unpinned reader", "pins_table.rs::pin_of_fd"]),
    ("D53", CHECKER,
     '    "libc.syscall.SYS_getdents64": frozenset(),\n',
     '    "libc.syscall.SYS_getdents64": frozenset({1}),\n',
     ["unpinned reader", "launch_env.rs::close_enumerated_range"]),
    ("D54", CHECKER,
     '    "libc.syscall.SYS_renameat2": frozenset({2, 4}),\n',
     "",
     ["stale UNTABLED_READERS pin", "rename_noreplace"]),
    ("D55", CHECKER,
     '    "libc.linkat": frozenset({1, 3}),\n',
     "",
     ["stale UNTABLED_READERS pin", "linkat_unnamed"]),
    ("D56", CHECKER,
     '    "libc.fstatfs": frozenset(),\n',
     '    "libc.fstatfs": frozenset({0}),\n',
     ["unpinned reader", "fd_is_on_overlayfs"]),
    ("D57", CHECKER,
     '    "libc.pread": frozenset(),\n',
     '    "libc.pread": frozenset({0}),\n',
     ["unpinned reader", "metered_io.rs::pread_once"]),
    ("D58", CHECKER,
     '    "libc.fchown": frozenset(),\n',
     '    "libc.fchown": frozenset({0}),\n',
     ["unpinned reader", "output.rs::handover_new_file"]),
    ("D59", CHECKER,
     '    "libc.closedir": frozenset(),\n',
     '    "libc.closedir": frozenset({0}),\n',
     ["unpinned reader", "inventory_workload.rs::drop"]),
    ("D71", CHECKER,
     '    "libc.mmap": frozenset(),\n',
     '    "libc.mmap": frozenset({4}),\n',
     ["unpinned reader", "discover.rs::validated_file_identity"]),
    ("D72", CHECKER,
     '    "libc.ioctl": frozenset(),\n',
     '    "libc.ioctl": frozenset({0}),\n',
     ["unpinned reader", "fanotify.rs::measure_fionread_unit"]),
    ("D73", CHECKER,
     '    "libc.fcntl": frozenset(),\n',
     '    "libc.fcntl": frozenset({0}),\n',
     ["unpinned reader", "refusal.rs::counter_object_preflight"]),
    ("D74", CHECKER,
     '    "libc.write": frozenset(),\n',
     '    "libc.write": frozenset({0}),\n',
     ["unpinned reader", "child.rs::child_exec_failure_errno"]),
    ("D75", CHECKER,
     '    "libc.getpwnam_r": frozenset(),\n',
     '    "libc.getpwnam_r": frozenset({0}),\n',
     ["unpinned reader", "launch_env.rs::production_passwd_by_name"]),
    ("D76", CHECKER,
     '    "libc.getpwuid_r": frozenset(),\n',
     '    "libc.getpwuid_r": frozenset({0}),\n',
     ["unpinned reader", "output.rs::account_name"]),
    ("D77", CHECKER,
     '    "libc.getgrouplist": frozenset(),\n',
     '    "libc.getgrouplist": frozenset({0}),\n',
     ["unpinned reader", "launch_env.rs::production_group_lookup"]),
    ("D78", CHECKER,
     '    "libc.syscall.SYS_bpf": frozenset(),\n',
     '    "libc.syscall.SYS_bpf": frozenset({1}),\n',
     ["unpinned reader", "scopekit-uprobe-multi/src/lib.rs::bpf"]),
    ("D95", CHECKER,
     '    "libc.read": frozenset(),\n',
     '    "libc.read": frozenset({0}),\n',
     ["unpinned reader", "lib.rs::read_handshake"]),
    ("D96", CHECKER,
     '    "libc.close": frozenset(),\n',
     '    "libc.close": frozenset({0}),\n',
     ["unpinned reader", "main.rs::close_fd"]),
    ("D97", CHECKER,
     '    "libc.isatty": frozenset(),\n',
     '    "libc.isatty": frozenset({0}),\n',
     ["unpinned reader", "dashboard.rs::fd_is_tty"]),
    ("D98", CHECKER,
     '    "libc.tcgetattr": frozenset(),\n',
     '    "libc.tcgetattr": frozenset({0}),\n',
     ["unpinned reader", "dashboard.rs::enter_fd"]),
    ("D99", CHECKER,
     '    "libc.tcsetattr": frozenset(),\n',
     '    "libc.tcsetattr": frozenset({0}),\n',
     ["unpinned reader", "dashboard.rs::drop"]),
    ("D100", CHECKER,
     '    "libc.send": frozenset(),\n',
     '    "libc.send": frozenset({0}),\n',
     ["unpinned reader", "sink.rs::write"]),
    ("D101", CHECKER,
     '    "libc.syscall.SYS_close_range": frozenset(),\n',
     '    "libc.syscall.SYS_close_range": frozenset({1}),\n',
     ["unpinned reader", "launch_env.rs::close"]),
    ("D102", CHECKER,
     '    "libc.syscall.SYS_pidfd_send_signal": frozenset(),\n',
     '    "libc.syscall.SYS_pidfd_send_signal": frozenset({1}),\n',
     ["unpinned reader", "process.rs::pidfd_send_signal"]),
    ("D103", CHECKER,
     '    "libc.dup2": frozenset(),\n',
     '    "libc.dup2": frozenset({0}),\n',
     ["unpinned reader", "dashboard.rs::end"]),
    ("D104", CHECKER,
     '    "libc.poll": frozenset(),\n',
     '    "libc.poll": frozenset({0}),\n',
     ["unpinned reader", "process.rs::poll_pidfd_once"]),
    ("D105", CHECKER,
     '    "libc.getsockopt": frozenset(),\n',
     '    "libc.getsockopt": frozenset({0}),\n',
     ["unpinned reader", "root_fence_runtime.rs::accept_owned"]),
]

# D2G: position mutants that share a flaggable caller with a D2F
# mutant (identical failure lines), so they run in their own batch.
# D62 shares its old-string with D50 (same AT line).
D2G = [
    ("D60", CHECKER,
     '    "libc.lseek": frozenset(),\n',
     '    "libc.lseek": frozenset({0}),\n',
     ["unpinned reader", "launch_env.rs::close_enumerated_range"]),
    ("D62", CHECKER,
     '    "libc.syscall.SYS_openat2", "libc.syscall.SYS_statx",\n',
     '    "libc.syscall.SYS_openat2",\n',
     ["stale UNTABLED_READERS pin", "statx_path"]),
]

# Q: selecting-position mutants that are behaviorally silent and must
# stay green. readdir/dirfd: the only in-tree DIR* operands are
# closure-local (no param flow) and the owning fn is already pinned
# via opendir. fchmod/ftruncate/fstatvfs: held-fd operands whose
# callers are pinned. Flagging any of these moves no pin today; if a
# future caller gains a param flow through one, this batch goes red
# and the position moves to a red batch.
Q = [
    ("Q1", CHECKER,
     '    "libc.readdir": frozenset(),\n',
     '    "libc.readdir": frozenset({0}),\n'),
    ("Q2", CHECKER,
     '    "libc.dirfd": frozenset(),\n',
     '    "libc.dirfd": frozenset({0}),\n'),
    ("Q3", CHECKER,
     '    "libc.fchmod": frozenset(),\n',
     '    "libc.fchmod": frozenset({0}),\n'),
    ("Q4", CHECKER,
     '    "libc.ftruncate": frozenset(),\n',
     '    "libc.ftruncate": frozenset({0}),\n'),
    ("Q5", CHECKER,
     '    "libc.fstatvfs": frozenset(),\n',
     '    "libc.fstatvfs": frozenset({0}),\n'),
    ("Q6", CHECKER,
     '    "libc.prctl": frozenset(),\n',
     '    "libc.prctl": frozenset({0}),\n'),
    # Q7 moved to D103: dup2{0} moves dashboard::end (saved derives
    # from self; the textual heuristic missed the flow).
    # Q8 moved to D104: poll{0} moves process::poll_pidfd_once
    # (target derives from params through locals).
    # Q9 moved to D105: getsockopt{0} moves accept_owned.
    ("Q10", CHECKER,
     '    "libc.syscall.SYS_prctl": frozenset(),\n',
     '    "libc.syscall.SYS_prctl": frozenset({1}),\n'),
    ("Q11", CHECKER,
     '    "libc.syscall.SYS_seccomp": frozenset(),\n',
     '    "libc.syscall.SYS_seccomp": frozenset({1}),\n'),
    ("Q12", CHECKER,
     '    "libc.syscall.SYS_LANDLOCK_ADD_RULE": frozenset(),\n',
     '    "libc.syscall.SYS_LANDLOCK_ADD_RULE": frozenset({1}),\n'),
    ("Q13", CHECKER,
     '    "libc.syscall.SYS_LANDLOCK_RESTRICT_SELF": frozenset(),\n',
     '    "libc.syscall.SYS_LANDLOCK_RESTRICT_SELF": frozenset({1}),\n'),
]

# No exemption class anymore: every resolved libc/nix call rows.
# (Batch A and the SIG batch retired with LIBC_NONFS_ALLOW/LIBC_SIG;
# rowed-table drops live in D1F.)


def batch_equiv(cwd, select=None):
    # One checker run per mutant: green carries no markers, so a
    # combined run could not attribute a break in equivalence.
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(BACKUP_META, "w", encoding="utf-8") as fh:
        fh.write(backup_head(cwd))
    with open(os.path.join(cwd, CHECKER), encoding="utf-8") as fh:
        pristine = fh.read()
    todo = Q if select is None else [Q[i] for i in select]
    try:
        for _id, rel, old, new in todo:
            assert rel == CHECKER, f"batch Q: {_id} touches {rel}"
            apply(os.path.join(cwd, rel), old, new)
            code, out = run_checker(cwd, facts=FACTS)
            assert code == 0, \
                f"batch Q: {_id} broke equivalence:\n{out[-2000:]}"
            with open(os.path.join(cwd, rel), "w", encoding="utf-8") as fh:
                fh.write(pristine)
        print(f"batch Q: {len(todo)}/{len(todo)} still green (equivalent)",
              flush=True)
    finally:
        with open(os.path.join(cwd, CHECKER), "w", encoding="utf-8") as fh:
            fh.write(pristine)

M = [
    ("M01", MIRRORS,
     'item = "parse_maps"\n',
     'item = "parse_mapz"\n',
     ["resolves 0x", "parse_mapz"]),
    ("M02", MIRRORS,
     'deltas = ["F1"]',
     'deltas = ["DXX"]',
     ["DXX", "not in"]),
    ("M03", MIRRORS,
     'copy_item = "oracle::parse_probed_maps_line"\nstate = "blocked"\n\n[[mirrors]]',
     'copy_item = "oracle::parse_probed_maps_line"\nstate = "blocked"\nxtra_key_zz = 1\n\n[[mirrors]]',
     ["unknown keys", "xtra_key_zz"]),
    ("M04", MIRRORS,
     'copy_file = "tests/differential_maps.rs"\ncopy_item = "oracle::parse_maps"',
     'copy_file = "../../zz.rs"\ncopy_item = "oracle::parse_maps"',
     ["escapes"]),
    ("M05", MIRRORS,
     'copy_item = "oracle::parse_maps"\n',
     "",
     ["without copy"]),
    ("M06", MIRRORS,
     'copy_item = "oracle::mapped_path"\ncopy_hash = "bb3a4ea4e7cc3c6f47c039bd00df729d3cbf967bf4a82060f997ab7247d40b78"\nstate = "mirrored"',
     'copy_item = "oracle::mapped_path"\ncopy_hash = "bb3a4ea4e7cc3c6f47c039bd00df729d3cbf967bf4a82060f997ab7247d40b78"\nstate = "switched"',
     ["still present", "mapped_path"]),
    ("M07", MIRRORS,
     'copy_item = "oracle::parse_task_start"\ncopy_hash = "1e059e46c31ce2bf2aa9613b78e4f33dea1e72c83b37c2716b95f16d78837d27"\nstate = "mirrored"',
     'copy_item = "oracle::parse_task_start"\ncopy_hash = "1e059e46c31ce2bf2aa9613b78e4f33dea1e72c83b37c2716b95f16d78837d27"\nstate = "blocke"',
     ["bad state", "blocke"]),
    ("M08", MIRRORS,
     'old_file = "src/discovery/scan/acquire.rs"\nitem = "MountinfoBound"\nold_hash = "78e73a92c4758f4dc277f35c7b9d4c532f875bb603b058cd0255dec062d361dd"\n',
     'old_file = "crates/shared/scopekit-procfs/src/mountinfo.rs"\nitem = "MountinfoBound"\nold_hash = "78e73a92c4758f4dc277f35c7b9d4c532f875bb603b058cd0255dec062d361dd"\n',
     ["inside the beside crate", "row 17"]),
    # M09: the row's file moves to product code without the item
    # (the skip.rs twin is token-identical, so it cannot stand in:
    # relocation between verbatim twins is accepted by design — the
    # frozen copy matches both — and documented in the report).
    ("M09", MIRRORS,
     'old_file = "src/discovery/scan/acquire.rs"\nitem = "MAPS_CEILING_REASON"\nold_hash = "6c7f6fc527bd62808eea173423b9fa4ae3e6f4472fd9f48a6b32901799c5a485"\n',
     'old_file = "src/timing.rs"\nitem = "MAPS_CEILING_REASON"\nold_hash = "6c7f6fc527bd62808eea173423b9fa4ae3e6f4472fd9f48a6b32901799c5a485"\n',
     ["resolves 0x", "row 8"]),
    ("M10", MIRRORS,
     'item = "overlay_row_for"\nold_hash = "aeccbdf71652b92df32c8344f14523b643745783fe439d35056cdc3312447694"\n',
     'item = "overlay_row_for"\nold_hash = "7eccbdf71652b92df32c8344f14523b643745783fe439d35056cdc3312447694"\n',
     # §3f compares the recorded old hash against the recomputed
     # span hash; one flipped nibble drifts (the copy side, whose
     # own recorded hash still matches, reports no drift).
     ["content drift", "row 25"]),
    ("M11", MIRRORS,
     'copy_item = "oracle_read::MountinfoStep"\n',
     'copy_item = "oracle_read::mountinfo_stop_parks"\n',
     ["kind drift", "row 19"]),
    ("M12", f"{LANE}/tests/differential_mountinfo.rs",
     "pub const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;",
     "pub const MAX_MOUNTINFO_BYTES: u64 = 63 * 1024 * 1024;",
     ["content drift", "row 10"]),
    # Row-set mutants (ex delete/duplicate M24/M25) moved to the
    # typed batch MT below (exact gap-table decisions); M26+ are
    # leg mutants decided by markers. M13-M23 are F1-batch labels.
    ("M26", MIRRORS,
     'copy_item = "oracle_pure::mount_super_options_for_tmpfs_device"\n',
     'copy_item = "oracle_pure::mount_super_options_for_tmpfs_devicZ"\n',
     ["resolves 0x", "devicZ"]),
    ("M27", MIRRORS,
     'copy_file = "tests/differential_stat.rs"\ncopy_item = "oracle::parse_task_state"\n'
     'copy_hash = "25e95f6e60875cd46f1b766fd7ae9468a27d307d0a62f5d8df3f80f7ae43ccf9"\n'
     'state = "mirrored"',
     'copy_file = "tests/does_not_exist_zz.rs"\ncopy_item = "oracle::parse_task_state"\n'
     'state = "switched"',
     ["not in extractor facts", "row 7"]),
    ("M28", MIRRORS,
     'copy_item = "oracle_read::MAX_MOUNTINFO_ENTRIES"\n'
     'copy_hash = "6b45a6c3da4d4cf84b2db8aec47837f93b06b69df0899f5a0792d6eac6e2ae9c"\n'
     'state = "mirrored"',
     'copy_item = "oracle_read::MAX_MOUNTINFO_ENTRIEZ"\n'
     'copy_hash = "6b45a6c3da4d4cf84b2db8aec47837f93b06b69df0899f5a0792d6eac6e2ae9c"\n'
     'state = "switched"',
     ["switched row carries copy_hash", "row 11"]),
    ("M29", MIRRORS,
     'old_file = "src/discovery/scan/acquire.rs"\nitem = "MAPS_ENTRY_CEILING_REASON"\n'
     'old_hash = "52b706b8261c2852bb3358cdbabcbb00bbc9e5b9a776b84888590a2461caa711"\n',
     'old_file = "src/records/skip.rs"\nitem = "MAPS_ENTRY_CEILING_REASON"\n'
     'old_hash = "52b706b8261c2852bb3358cdbabcbb00bbc9e5b9a776b84888590a2461caa711"\n',
     ["content drift", "MAPS_ENTRY_CEILING_REASON"]),
    # M30: schema downgrade (schema 4 asserts file-bound hashes).
    ("M30", MIRRORS,
     "schema = 4\n",
     "schema = 3\n",
     ["schema != 4"]),
    # M31: recorded copy_hash nibble flip on the otherwise
    # untouched row 48 (verbatim intact: only the copy-hash assert
    # kills it; row 2's copy lines are consumed by M04/M05 and its
    # "row 2" marker is masked by M10's "row 25").
    ("M31", MIRRORS,
     'copy_item = "oracle::parse_user_ns_link"\n'
     'copy_hash = "dd0b5cfd0e291eb5f985fe96044de3d0a7799fa062e7a35b57e7d9dd3ed5e8d3"\n',
     'copy_item = "oracle::parse_user_ns_link"\n'
     'copy_hash = "cd0b5cfd0e291eb5f985fe96044de3d0a7799fa062e7a35b57e7d9dd3ed5e8d3"\n',
     ["content drift", "row 48"]),
]

# Typed row-set batch: delete/duplicate/rename-row mutants decided
# by exact gap-table equality (strict MIRROR-GAP records from
# --emit-mirror-gaps), not log substrings. One checker run per
# mutant: gap tables do not attribute cumulatively.
# (id, path-rel, old, new, [expected gap lines, sorted]).
MT = [
    # T01 (ex M24): duplicated row pair (dup lands at index 48).
    ("T01", MIRRORS,
     '[[mirrors]]\nold_file = "src/timing.rs"\nitem = "parse_status_hwm_kb"\n'
     'old_hash = "b8c68037eda49e3a5271f870ae6bbab61fab24c4ae67b053d5dfc02cf7862cc1"\n'
     'copy_file = "tests/differential_status.rs"\n'
     'copy_item = "oracle::parse_status_hwm_kb"\n'
     'copy_hash = "81aaa1e87795029a373c747f9afdde39191ec95d738667101484d35de39ff9f5"\n'
     'state = "mirrored"\n',
     '[[mirrors]]\nold_file = "src/timing.rs"\nitem = "parse_status_hwm_kb"\n'
     'old_hash = "b8c68037eda49e3a5271f870ae6bbab61fab24c4ae67b053d5dfc02cf7862cc1"\n'
     'copy_file = "tests/differential_status.rs"\n'
     'copy_item = "oracle::parse_status_hwm_kb"\n'
     'copy_hash = "81aaa1e87795029a373c747f9afdde39191ec95d738667101484d35de39ff9f5"\n'
     'state = "mirrored"\n'
     '\n[[mirrors]]\n'
     'old_file = "src/discovery/identity/file_proofs_mounts.rs"\n'
     'item = "tmpfs_row_super_options_for_device"\n'
     'old_hash = "1646e1c7335b000cb83340c776622c19408136001a00dd6683e16bc9c2813131"\n'
     'copy_file = "tests/differential_mountinfo.rs"\n'
     'copy_item = "oracle_pure::tmpfs_row_super_options_for_device"\n'
     'copy_hash = "27a308c00aa0aefa052de67a6db278ed2e7114292c3b1d48df623d5617f93f28"\n'
     'state = "mirrored"\n',
     ["MIRROR-GAP\tdup-copy\t48\t5\t"
      "crates/shared/scopekit-procfs/tests/differential_mountinfo.rs\t"
      "oracle_pure::tmpfs_row_super_options_for_device",
      "MIRROR-GAP\tdup-old\t48\t5\t"
      "src/discovery/identity/file_proofs_mounts.rs\t"
      "tmpfs_row_super_options_for_device"]),
    # T02 (ex M25): deleted row (the pinned twin pair is unrowed).
    ("T02", MIRRORS,
     '[[mirrors]]\nold_file = "src/timing.rs"\nitem = "parse_status_hwm_kb"\n'
     'old_hash = "b8c68037eda49e3a5271f870ae6bbab61fab24c4ae67b053d5dfc02cf7862cc1"\n'
     'copy_file = "tests/differential_status.rs"\n'
     'copy_item = "oracle::parse_status_hwm_kb"\n'
     'copy_hash = "81aaa1e87795029a373c747f9afdde39191ec95d738667101484d35de39ff9f5"\n'
     'state = "mirrored"\n',
     "",
     ["MIRROR-GAP\tunrowed\tsrc/timing.rs\tparse_status_hwm_kb\t"
      "crates/shared/scopekit-procfs/tests/differential_status.rs\t"
      "oracle::parse_status_hwm_kb"]),
    # T03: renamed old item (the claimed pair is underived and the
    # true pair is unrowed).
    ("T03", MIRRORS,
     'item = "mapped_path"\n',
     'item = "mapped_patZ"\n',
     ["MIRROR-GAP\trowed-underived\t1\t"
      "crates/manifest/src/maps.rs\tmapped_patZ\t"
      "crates/shared/scopekit-procfs/tests/differential_maps.rs\t"
      "oracle::mapped_path",
      "MIRROR-GAP\tunrowed\tcrates/manifest/src/maps.rs\tmapped_path\t"
      "crates/shared/scopekit-procfs/tests/differential_maps.rs\t"
      "oracle::mapped_path"]),
]

# S2's predicted gap table (P-mirror-norow unrowed + P-mirror-oldlit
# rowed-underived on the copyreloc-repointed row 8 (misc copy);
# copydup dedups by pair and stays quiet).
S2_GAPS = [
    "MIRROR-GAP\trowed-underived\t8\t"
    "src/discovery/scan/acquire.rs\tMAPS_CEILING_REASON\t"
    "crates/shared/scopekit-procfs/tests/differential_misc.rs\t"
    "oracle::MAPS_CEILING_REASON",
    "MIRROR-GAP\tunrowed\tsrc/discovery/retained_member.rs\tparse_stat\t"
    "crates/shared/scopekit-procfs/tests/differential_stat.rs\t"
    "oracle::parse_stat",
]


def batch_mirror(cwd):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(BACKUP_META, "w", encoding="utf-8") as fh:
        fh.write(backup_head(cwd))
    with open(os.path.join(cwd, MIRRORS), encoding="utf-8") as fh:
        pristine = fh.read()
    with open(os.path.join(BACKUP_DIR, MIRRORS.replace("/", "_")),
              "w", encoding="utf-8") as fh:
        fh.write(pristine)
    code, out = run_emit(cwd, FACTS)
    gaps = mirror_gaps(out)
    assert code == 0 and not gaps, \
        f"batch MT: pristine not gap-free: exit {code} gaps {gaps[:3]}"
    print("batch MT: pristine gap-free", flush=True)
    try:
        for _id, rel, old, new, want in MT:
            assert rel == MIRRORS, f"batch MT: {_id} touches {rel}"
            apply(os.path.join(cwd, rel), old, new)
            code, out = run_emit(cwd, FACTS)
            gaps = mirror_gaps(out)
            assert code != 0, f"batch MT: {_id} stayed green!"
            assert gaps == sorted(want), \
                f"batch MT: {_id} gap table:\n{gaps}\nwant:\n{sorted(want)}"
            with open(os.path.join(cwd, rel), "w", encoding="utf-8") as fh:
                fh.write(pristine)
            print(f"batch MT: {_id} red ({len(want)} gaps)", flush=True)
    finally:
        with open(os.path.join(cwd, MIRRORS), "w", encoding="utf-8") as fh:
            fh.write(pristine)
        with open(os.path.join(cwd, MIRRORS), encoding="utf-8") as fh:
            assert fh.read() == pristine, "restore failed for MIRRORS.toml"

O = [
    ("O01", f"{LANE}/tests/differential_stat.rs",
     "file=src/process.rs item=stat_state_is_dead",
     "file=src/discovery/engine.rs item=stat_state_is_dead",
     ["unresolved", "engine.rs"]),
    ("O02", f"{LANE}/tests/differential_maps.rs",
     "item=parse_maps "
     "hash=5ef8dfee9fdb63d6851afe85e37b6f2d945c990953b50397afcf74a77de24a03",
     "item=parse_maps",
     ["malformed"]),
    ("O03", f"{LANE}/tests/differential_stat.rs",
     "// oracle-pin: file=src/process.rs item=stat_state_live_word "
     "hash=e5108ee4d977026f211e308205cccf575b3c43e3cfcc524e2b5a73ba0f4d3d5f",
     "// old-pin: src/process.rs:2645:stat_state_live_word:def",
     ["non-canonical"]),
    # Round 2: pins anchor to THE item (file + full path + hash).
    # O04: wrong file holding a same-named item (free fn vs method).
    ("O04", f"{LANE}/tests/differential_misc.rs",
     "file=src/discovery/retained_member.rs item=open_proc_dir",
     "file=src/process.rs item=open_proc_dir",
     ["unresolved", "open_proc_dir"]),
    # O05a/b: shape offset slid outside the item span: member
    # 1 -> 444 (line 697), task 1 -> 294 (line 902).
    ("O05a", f"{LANE}/tests/differential_status.rs",
     "item=OsExitIo::member_tgid "
     "hash=8dfc5067ea5d7a04b4b2311ec9a963fee1546d6390a82c1b0ee22c3f1e7a769b "
     "shape=1:4c4b9cd806db8daf4cc0372b71814b61ea8f4be2e9315fec2ec1405145bd6b33",
     "item=OsExitIo::member_tgid "
     "hash=8dfc5067ea5d7a04b4b2311ec9a963fee1546d6390a82c1b0ee22c3f1e7a769b "
     "shape=444:4c4b9cd806db8daf4cc0372b71814b61ea8f4be2e9315fec2ec1405145bd6b33",
     ["shape", "member_tgid"]),
    ("O05b", f"{LANE}/tests/differential_status.rs",
     "item=OsExitIo::task_tgid "
     "hash=e4211a916387069616ee22f402f335a3a60c246679a81d92c72751aae68a1336 "
     "shape=1:85f2f58cba62f5d5bd1265e6e5b399a2d70725a82f7e38d9e4ad9053a60d5d9e",
     "item=OsExitIo::task_tgid "
     "hash=e4211a916387069616ee22f402f335a3a60c246679a81d92c72751aae68a1336 "
     "shape=294:85f2f58cba62f5d5bd1265e6e5b399a2d70725a82f7e38d9e4ad9053a60d5d9e",
     ["shape", "task_tgid"]),
    # O05c: shape offset inside the span but on the wrong line.
    ("O05c", f"{LANE}/tests/differential_status.rs",
     "item=read_relative_tgid "
     "hash=23e5162d04a59a8e508005ffeec41c4a8184c3b2186bd9a85ff9f57166bde211 "
     "shape=5:68795d02fa72b4edf96e12e72103737d5150aff29de51d45821480444e5225f1",
     "item=read_relative_tgid "
     "hash=23e5162d04a59a8e508005ffeec41c4a8184c3b2186bd9a85ff9f57166bde211 "
     "shape=6:68795d02fa72b4edf96e12e72103737d5150aff29de51d45821480444e5225f1",
     ["shape token mismatch", "read_relative_tgid"]),
    # O06a: recorded hash flipped on a MIRRORS-rowed item (the pin
    # fires while §3f stays green: source == copy still holds).
    ("O06a", f"{LANE}/tests/differential_stat.rs",
     "item=read_stat_bytes "
     "hash=1933f72158e6c6c0d095a66b6d7751037755673c872dcd49aaa649ba8c8d3115",
     "item=read_stat_bytes "
     "hash=1933f72158e6c6c0d095a66b6d7751037755673c872dcd49aaa649ba8c8d3118",
     ["content drift", "read_stat_bytes"]),
    # O07-O09: pin field validators.
    ("O07", f"{LANE}/tests/differential_maps.rs",
     "item=executable_file_keys",
     "item=executable-file-keys",
     ["bad pin item"]),
    ("O08", f"{LANE}/tests/differential_maps.rs",
     "item=mapped_path "
     "hash=9f99c949abbf83af4851b9b9268d30bb01d36651e9f44515ed5963c7f129d62b",
     "item=mapped_path hash=ZZZ",
     ["bad pin hash"]),
    ("O09", f"{LANE}/tests/differential_status.rs",
     "shape=33:e2238ef10b8b1747227dc8a40e637ffbfcfc38c6569a33602ff83caed1107f62",
     "shape=33:ZZZ",
     ["bad pin shape"]),
    # O10: pin relocated to a verbatim twin (skip.rs holds a
    # token-identical MAPS_CEILING_REASON): file-binding must drift.
    ("O10", f"{LANE}/tests/differential_maps.rs",
     "file=src/discovery/scan/acquire.rs item=MAPS_CEILING_REASON",
     "file=src/records/skip.rs item=MAPS_CEILING_REASON",
     ["content drift", "MAPS_CEILING_REASON"]),
]

M24_DUP_LINE = "| `crates/manifest/src/maps.rs:82` | `parse_maps` | `exact:parse_maps` | `maps::parse_maps` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN | parse_maps \\| maps::parse_maps |\n"


def batch_dup(cwd):
    p = os.path.join(cwd, CALLERS)
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    assert text.count(M24_DUP_LINE) == 1
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text.replace(M24_DUP_LINE, M24_DUP_LINE + M24_DUP_LINE))
    try:
        code, out = run_checker(cwd)
        assert code != 0, "batch DUP: checker stayed green!"
        assert "duplicate" in out and "maps.rs:82" in out, "DUP markers absent"
        print("batch DUP: 1/1 red", flush=True)
    finally:
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)


def batch_o_drift(cwd):
    # O06b: true source drift. One body token of the shape-pinned
    # OsExitIo::member_tgid changes under a replayed FACTS dump: the
    # edit is line-count neutral, so the replayed spans stay valid
    # and only the pin's recomputed hash moves. Runs in a scratch
    # export because §0 refuses dirty product sources in place.
    work = tempfile.mkdtemp(prefix="o06b-")
    try:
        archive = subprocess.run(
            ["git", "archive", "HEAD"], cwd=cwd, capture_output=True,
            check=True, timeout=300)
        subprocess.run(["tar", "-x", "-C", work], input=archive.stdout,
                       check=True, timeout=300)
        fp = os.path.join(work, "src/process/leader_exit.rs")
        with open(fp, encoding="utf-8") as fh:
            text = fh.read()
        old = ('        let text = read_relative(member.as_fd(), c"status", '
               "STATUS_BYTES)?;\n"
               "        text.lines()\n"
               '            .find_map(|line| line.strip_prefix("Tgid:"))\n'
               "            .ok_or(())?\n"
               "            .trim()\n"
               "            .parse()\n"
               "            .map_err(|_| ())\n")
        assert text.count(old) == 1, "O06b anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, old.replace("|_|", "|_e|", 1)))
        code, out = run_checker(work, facts=FACTS)
        assert code != 0, "batch O06b: checker stayed green on drift!"
        assert "content drift" in out and "member_tgid" in out, \
            "batch O06b: drift markers absent"
        print("batch O06b: 1/1 red (true drift)", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def scratch_worktree(root, prefix):
    """Scratch tree for src batches: `git worktree` by default,
    `git archive` export under `--scratch-copy` (no worktree, no new
    repo state; the clean-tree assert above makes the export equal
    the worktree). Returns (workdir, cleanup-thunk). The export has
    no .git, so §0 hygiene passes vacuously in scratch; the
    MISSING/marker assertions are the signal, unaffected by hygiene.
    Under `--scratch-dir=PATH`, PATH (a clean-HEAD export made
    beforehand) is planted and run in place and left behind for the
    caller to remove, so the export and the run fit separate calls.
    """
    if SCRATCH_COPY and SCRATCH_DIR is not None:
        assert os.path.isdir(os.path.join(SCRATCH_DIR, "src")), \
            f"--scratch-dir {SCRATCH_DIR} is not a tree export"
        return SCRATCH_DIR, lambda: None
    work = tempfile.mkdtemp(prefix=prefix)
    if SCRATCH_COPY:
        archive = subprocess.run(
            ["git", "archive", "HEAD"], cwd=root, capture_output=True,
            check=True, timeout=300)
        subprocess.run(["tar", "-x", "-C", work], input=archive.stdout,
                       check=True, timeout=300)
        return work, lambda: shutil.rmtree(work, ignore_errors=True)
    subprocess.run(["git", "worktree", "add", "--detach", work, "HEAD"],
                   cwd=root, check=True, capture_output=True, text=True,
                   timeout=300)
    return work, lambda: subprocess.run(
        ["git", "worktree", "remove", "--force", work],
        cwd=root, capture_output=True, timeout=300)


def commit_scratch(work, message):
    if SCRATCH_COPY:
        return
    subprocess.run(["git", "add", "-A"], cwd=work, check=True,
                   capture_output=True, timeout=300)
    subprocess.run(
        ["git", "-c", "user.email=sweep@test", "-c", "user.name=sweep",
         "commit", "-qm", message], cwd=work,
        check=True, capture_output=True, timeout=300)


def batch_src(root):
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True,
        timeout=120)
    assert status.stdout.strip() == "", \
        f"batch S needs a clean tree (commit first): {status.stdout.strip()[:200]}"
    import sys as _sys
    _sys.path.insert(0, os.path.join(root, f"{LANE}/scripts"))
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "cc", os.path.join(root, CHECKER))
    cc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cc)
    work, cleanup = scratch_worktree(root, "mutsweep-")
    try:
        probes = [
            ("src/discovery/engine/loader_arm.rs", "maps_is_empty",
             '    let _sweep = std::fs::read_to_string(proc_root.join("sweep_probe"));'),
            ("src/discovery/engine.rs", "scope_pids",
             '    let _sweep = std::fs::File::open(proc_root.join("sweep_probe_maps"));'),
            ("src/timing.rs", "read_resource_sample",
             '    let _sweep = read_proc_file("/proc/sweep_probe");'),
        ]
        for rel, fn, probe in probes:
            fp = os.path.join(work, rel)
            fm = cc.FileModel(work, rel)
            lines = open(fp, encoding="utf-8").read().split("\n")
            _n, s, _e = next(x for x in fm.fn_spans if x[0] == fn)
            lines.insert(s, probe)
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
        commit_scratch(work, "sweep: unrowed reads")
        code, out = run_checker(work)
        assert code != 0, "batch S: checker stayed green!"
        # Line numbers shift under insertion; match (file, sym, kind).
        want = [
            ("src/discovery/engine/loader_arm.rs", "maps_is_empty",
             "call:read_to_string:proc_root"),
            ("src/discovery/engine.rs", "scope_pids",
             "call:File-open:proc_root"),
            ("src/timing.rs", "read_resource_sample",
             "call:read_proc_file:literal"),
        ]
        for p, sym, kind in want:
            assert any(ln.startswith("  - MISSING row for ")
                       and p in ln and f"`{sym}`" in ln and f"`{kind}`" in ln
                       for ln in out.splitlines()), f"batch S: no MISSING for {p} {sym}"
        print("batch S: 3/3 red (3 unrowed reads MISSING)", flush=True)
    finally:
        cleanup()
        # Importing the checker writes __pycache__; leave no dirt.
        shutil.rmtree(os.path.join(root, LANE, "scripts", "__pycache__"),
                      ignore_errors=True)


# Fix-6 S2 probes: new top-level fns (B2.5's readlinkat/exists/unknown
# plus one position probe per fix-6 selecting shape without a pin
# kill). Paramless fns assert MISSING only; param-carrying fns assert
# MISSING plus the unpinned-reader failure their position implies.
S2_TOP_PROBES = '''
fn sweep_b1_readlinkat_zz() {
    let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_b1_zz".as_ptr(), std::ptr::null_mut(), 0) };
}
fn sweep_b2_exists_zz() {
    let _sweep = std::path::Path::new("/proc/sweep_b2_zz").exists();
}
fn sweep_b3_unknown_zz() {
    let _sweep = unsafe { libc::sweep_unknown_fs_zz(c"/proc/sweep_b3_zz".as_ptr()) };
}
fn sweep_p1_readlinkat_name_zz(name: &std::ffi::CStr) {
    let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, name.as_ptr(), std::ptr::null_mut(), 0) };
}
fn sweep_p2_faccessat_name_zz(name: &std::ffi::CStr) {
    let _sweep = unsafe { libc::faccessat(libc::AT_FDCWD, name.as_ptr(), 0) };
}
fn sweep_p3_statx_zz(dirfd: i32, name: &std::ffi::CStr) {
    let _sweep = unsafe { libc::statx(dirfd, name.as_ptr(), 0, 0, std::ptr::null_mut()) };
}
fn sweep_p4_renameat_names_zz(old: &std::path::Path, new: &std::path::Path) {
    let _sweep = unsafe { libc::renameat(0, old.as_ptr(), 0, new.as_ptr(), 0) };
}
fn sweep_p5_fanotify_path_zz(path: &std::ffi::CStr) {
    let _sweep = unsafe { libc::fanotify_mark(0, 0, 0, libc::AT_FDCWD, path.as_ptr()) };
}
fn sweep_p6a_mkdirat_name_zz(name: &std::ffi::CStr) {
    let _sweep = unsafe { libc::mkdirat(libc::AT_FDCWD, name.as_ptr(), 0o777) };
}
fn sweep_p6b_unlinkat_name_zz(name: &std::ffi::CStr) {
    let _sweep = unsafe { libc::unlinkat(libc::AT_FDCWD, name.as_ptr(), 0) };
}
fn sweep_p7a_readlink_zz(p: &std::path::Path) {
    let _sweep = p.read_link();
}
fn sweep_p7b_readdir_zz(p: &std::path::Path) {
    let _sweep = p.read_dir();
}
fn sweep_s1_sys_arith_zz() {
    let _sweep = unsafe { libc::syscall(libc::SYS_gettid + 1) };
}
fn sweep_s2_sys_prefix_zz() {
    let _sweep = unsafe { libc::syscall(mySYS_gettid) };
}
fn sweep_s3_sys_string_zz() {
    let _sweep = unsafe { libc::syscall("SYS_gettid") };
}
fn sweep_s4_sys_cast_zz() {
    let _sweep = unsafe { libc::syscall(libc::SYS_gettid as libc::c_long) };
}
fn sweep_s5_sys_numeric_zz() {
    let _sweep = unsafe { libc::syscall(444) };
}
fn sweep_s6_sys_bare_zz() {
    let _sweep = unsafe { libc::syscall(SYS_gettid) };
}
fn sweep_s7_sys_libc_zz() {
    let _sweep = unsafe { libc::syscall(libc::SYS_gettid) };
}
fn sweep_s8_sys_comment_zz() {
    let _sweep = unsafe { libc::syscall(SYS_gettid /* tag */) };
}
'''

# Fix-8 S2 probes: nested `#[cfg(test)]` attribution (F2 hole).
# Wrapper items keep the attributed construct below depth 0, where
# the old classifier marked only the next line. The block probe also
# carries a product call after the block, which must stay product.
S2_CFG_PROBES = '''
mod sweep_cfg_wrap_mod_zz {
    #[cfg(test)]
    mod sweep_cfg_mod_zz {
        fn sweep_cfg_mod_inner_zz() {
            let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_cfg_m".as_ptr(), std::ptr::null_mut(), 0) };
        }
    }
}
fn sweep_cfg_block_zz() {
    #[cfg(test)]
    unsafe {
        let _sweep = libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_cfg_b".as_ptr(), std::ptr::null_mut(), 0);
    }
    let _sweep = unsafe { libc::faccessat(libc::AT_FDCWD, c"/proc/sweep_cfg_b2".as_ptr(), 0) };
}
mod sweep_cfg_wrap_impl_zz {
    struct SweepCfgImplInner;
    #[cfg(test)]
    impl SweepCfgImplInner {
        fn sweep_cfg_impl_inner_zz() {
            let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_cfg_i".as_ptr(), std::ptr::null_mut(), 0) };
        }
    }
}
fn sweep_cfg_field_wrap_zz() -> u32 {
    struct SweepCfgField { fault: u32, other: u32 }
    SweepCfgField {
        #[cfg(test)]
        fault: 0,
        other: 1,
    }.other
}
fn sweep_cfg_field_after_zz() {
    let _sweep = unsafe { libc::faccessat(libc::AT_FDCWD, c"/proc/sweep_cfg_f2".as_ptr(), 0) };
}
mod sweep_cfg_wrap_gen_zz {
    #[cfg(test)]
    fn sweep_cfg_gen_inner_zz<'a, T>(x: &'a T) -> &'a T {
        let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_cfg_g".as_ptr(), std::ptr::null_mut(), 0) };
        x
    }
}
'''

# Fix-9 S2 probes: Devin-shape attribution through the syn JSON
# (no Python classifier). A #[cfg(test)] unsafe fn stays silent; a
# product fn after a #[cfg(test)] macro item, and a product impl
# after a macro item, must surface; a nix call rows nix-unknown
# plus the unlisted-nix judge line.
S2_ATTR_PROBES = '''
#[cfg(test)]
unsafe fn sweep_attr_testfn_zz() {
    let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_attr_t".as_ptr(), std::ptr::null_mut(), 0) };
}
#[cfg(test)]
thread_local! {
    static SWEEP_ATTR_TL_ZZ: u32 = 0;
}
fn sweep_attr_after_macro_zz() {
    let _sweep = unsafe { libc::faccessat(libc::AT_FDCWD, c"/proc/sweep_attr_m".as_ptr(), 0) };
}
sweep_attr_dummy_zz! {}
struct SweepAttrImplZz;
impl SweepAttrImplZz {
    fn sweep_attr_impl_call_zz(&self) {
        let _sweep = unsafe { libc::readlinkat(libc::AT_FDCWD, c"/proc/sweep_attr_i".as_ptr(), std::ptr::null_mut(), 0) };
    }
}
fn sweep_attr_nix_zz() {
    let _sweep = nix::unistd::getpid();
}
'''

# (sym, kind): MISSING required (product after/around macro items).
S2_ATTR_WANTS = [
    ("sweep_attr_after_macro_zz", "call:libc-faccessat:literal"),
    ("sweep_attr_impl_call_zz", "call:libc-readlinkat:literal"),
    ("sweep_attr_nix_zz", "call:nix-unknown:unknown"),
]

# (sym, kind): no MISSING line may carry both (test-attributed).
S2_CFG_ABSENT = [
    ("sweep_cfg_mod_inner_zz", "call:libc-readlinkat:literal"),
    ("sweep_cfg_block_zz", "call:libc-readlinkat:literal"),
    ("sweep_cfg_impl_inner_zz", "call:libc-readlinkat:literal"),
    ("sweep_cfg_gen_inner_zz", "call:libc-readlinkat:literal"),
]

S2_ATTR_ABSENT = [
    ("sweep_attr_testfn_zz", "call:libc-readlinkat:literal"),
]

# (sym, kind): MISSING required (product after the cfg block/field).
S2_CFG_WANTS = [
    ("sweep_cfg_block_zz", "call:libc-faccessat:literal"),
    ("sweep_cfg_field_after_zz", "call:libc-faccessat:literal"),
]

S2_TOP_WANTS = [
    ("sweep_b1_readlinkat_zz", "call:libc-readlinkat:literal"),
    ("sweep_b2_exists_zz", "call:exists:literal"),
    ("sweep_b3_unknown_zz", "call:libc-unknown:literal"),
    ("sweep_p1_readlinkat_name_zz", "call:libc-readlinkat:unknown"),
    ("sweep_p2_faccessat_name_zz", "call:libc-faccessat:unknown"),
    ("sweep_p3_statx_zz", "call:libc-statx:unknown"),
    ("sweep_p4_renameat_names_zz", "call:libc-renameat:unknown"),
    ("sweep_p5_fanotify_path_zz", "call:libc-fanotify_mark:unknown"),
    ("sweep_p6a_mkdirat_name_zz", "call:libc-mkdirat:unknown"),
    ("sweep_p6b_unlinkat_name_zz", "call:libc-unlinkat:unknown"),
    ("sweep_p7a_readlink_zz", "call:read_link:unknown"),
    ("sweep_p7b_readdir_zz", "call:read_dir:unknown"),
    ("sweep_s1_sys_arith_zz", "call:libc-unknown:unknown"),
    ("sweep_s2_sys_prefix_zz", "call:libc-unknown:unknown"),
    ("sweep_s4_sys_cast_zz", "call:libc-unknown:unknown"),
    ("sweep_s5_sys_numeric_zz", "call:libc-unknown:unknown"),
    ("sweep_s6_sys_bare_zz", "call:libc-syscall-gettid:unknown"),
    ("sweep_s7_sys_libc_zz", "call:libc-syscall-gettid:unknown"),
    ("sweep_s8_sys_comment_zz", "call:libc-syscall-gettid:unknown"),
]

# Fail-line-only: a bare string literal is CLEAN (no record, hence no
# MISSING) but §6c still names it unresolved (counted below).
S2_TOP_FAIL_ONLY = [
    "sweep_s3_sys_string_zz",
]

# Round 9: the s6/s7/s8 twins moved to S2_TOP_WANTS. They key to
# libc.syscall.SYS_gettid exactly as before (the keying rule is
# unchanged: bare, libc::-prefixed and comment forms still key
# identically, now to a pinned tag), and a pinned tag with live
# rowed sites must surface unrowed sites as MISSING.
S2_TOP_ABSENT_MISSING = [
]

S2_TOP_UNPINNED = [
    "sweep_p1_readlinkat_name_zz",
    "sweep_p2_faccessat_name_zz",
    "sweep_p3_statx_zz",
    "sweep_p4_renameat_names_zz",
    "sweep_p5_fanotify_path_zz",
    "sweep_p6a_mkdirat_name_zz",
    "sweep_p6b_unlinkat_name_zz",
    "sweep_p7a_readlink_zz",
    "sweep_p7b_readdir_zz",
]

# Sibling-visibility probe: a new crate under crates/shared must be
# enumerated by both grep and syn walks (anchored exclusion).
S2_SIBLING = '''fn sweep_sib_zz() {
    let _text = std::fs::read("/proc/sweep_sib_zz");
    let _shape = parse_stat;
}
'''

S2_SIBLING_WANTS = ["exact:parse_stat", "call:read:literal"]


def _s2_emit_gaps(work, facts):
    code, out = run_emit(work, facts)
    assert code != 0, "batch S2: emit run stayed green!"
    return mirror_gaps(out)


def batch_src2(root):
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True,
        timeout=120)
    assert status.stdout.strip() == "", \
        f"batch S2 needs a clean tree (commit first): {status.stdout.strip()[:200]}"
    import sys as _sys
    _sys.path.insert(0, os.path.join(root, f"{LANE}/scripts"))
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "cc", os.path.join(root, CHECKER))
    cc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cc)
    work, cleanup = scratch_worktree(root, "mutsweep2-")
    try:
        probes = [
            ("src/discovery/engine/loader_arm.rs", "maps_is_empty",
             '    let _sweep = std::fs::OpenOptions::open(&std::fs::OpenOptions::new(), proc_root.join("sweep_ufcs"));',
             ("src/discovery/engine/loader_arm.rs", "maps_is_empty", "call:open:proc_root")),
            ("src/discovery/engine.rs", "scope_pids",
             '    use std::fs::read as sweep_read_alias;\n'
             '    let _sweep = sweep_read_alias("/proc/sweep_alias");',
             ("src/discovery/engine.rs", "scope_pids", "call:read:literal")),
            ("src/timing.rs", "read_resource_sample",
             '    let _sweep = proc_root.join("sweep_canon").canonicalize();',
             ("src/timing.rs", "read_resource_sample", "call:canonicalize:proc_root")),
            ("src/scope.rs", "filesystem_magic",
             '    sweep_opaque_zz!{ read => "/proc/sweep_opaque" }',
             ("src/scope.rs", "filesystem_magic", "call:opaque:unknown")),
            ("src/scope.rs", "place",
             '    let _sweep = no_such_mod_zz::read("/proc/sweep_unres");',
             ("src/scope.rs", "place", "call:unresolved:literal")),
            ("src/run/launch_exec.rs", "resolve_program",
             '    use std::fs::read;\n'
             '    let read = |x: &str| x.len();\n'
             '    let _sweep = read("/proc/sweep_ambig");',
             ("src/run/launch_exec.rs", "resolve_program", "call:unresolved:literal")),
        ]
        for rel, fn, probe, _want in probes:
            fp = os.path.join(work, rel)
            fm = cc.FileModel(work, rel)
            lines = open(fp, encoding="utf-8").read().split("\n")
            _n, s, _e = next(x for x in fm.fn_spans if x[0] == fn)
            lines.insert(s, probe)
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
        # S4 (§6a staleness): the metered_task body stops reading.
        fp = os.path.join(work, "src/process/view_filesystem.rs")
        text = open(fp, encoding="utf-8").read()
        old = "metered_io::read_record(path, STAT_LIMIT, admit)"
        assert text.count(old) == 1
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(
                old, "metered_io::read_record_missing_zz(path, STAT_LIMIT, admit)"))
        # Fix-6 top-level probe fns (run.rs, after the first use).
        fp = os.path.join(work, "src/run.rs")
        text = open(fp, encoding="utf-8").read()
        anchor = "use crate::attach::{CapturePolicy, Scope, Session};\n"
        assert text.count(anchor) == 1, "S2 run.rs anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(
                anchor, anchor + S2_TOP_PROBES + S2_CFG_PROBES
                + S2_ATTR_PROBES))
        # Fix-6 sibling-visibility probe (new crate under shared/).
        sib = os.path.join(work, "crates/shared/sweep_sib_zz/src/lib.rs")
        os.makedirs(os.path.dirname(sib), exist_ok=True)
        with open(sib, "w", encoding="utf-8") as fh:
            fh.write(S2_SIBLING)
        # Round-2 L3 probes: test-header linkage must be parser-backed,
        # not regex + substring. P-L3o: the oracle call becomes a
        # comment (the `oracle::X` substring survives in the body).
        fp = os.path.join(work, f"{LANE}/tests/differential_stat.rs")
        text = open(fp, encoding="utf-8").read()
        old = "            oracle::stat_state_is_dead(word)\n"
        assert text.count(old) == 1, "S2 L3o anchor moved"
        text = text.replace(
            old, "            // oracle::stat_state_is_dead(word)\n")
        # P-L3n: the new-side call becomes a string literal.
        old = "        match procfs::parse_stat(bytes) {\n"
        assert text.count(old) == 1, "S2 L3n anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, '        match "procfs::parse_stat" {\n'))
        # P-L3t: a duplicate test fn (full body copy, so the old
        # first-match-wins lookup stays green) in another file.
        src = os.path.join(
            work, f"{LANE}/tests/differential_status.rs")
        fm = cc.FileModel(work, f"{LANE}/tests/differential_status.rs")
        _n, s, e = next(x for x in fm.fn_spans
                        if x[0] == "status_fields_match_the_oracle")
        lines = open(src, encoding="utf-8").read().split("\n")
        assert lines[s - 2].strip() == "#[test]", "S2 L3t attr moved"
        dup = "\n".join(lines[s - 2:e])
        assert dup.count("fn status_fields_match_the_oracle") == 1
        fp = os.path.join(work, f"{LANE}/tests/differential_misc.rs")
        with open(fp, encoding="utf-8") as fh:
            assert fh.read().endswith("}\n"), "S2 L3t anchor moved"
        with open(fp, "a", encoding="utf-8") as fh:
            fh.write("\n" + dup + "\n")
        # P-amb: two same-path items in one product file plus a pin
        # naming that path (the hash is a dummy: ambiguity fires
        # before any hash is read).
        fp = os.path.join(work, "src/timing.rs")
        with open(fp, encoding="utf-8") as fh:
            assert fh.read().endswith("}\n"), "S2 amb anchor moved"
        with open(fp, "a", encoding="utf-8") as fh:
            fh.write("\nconst sweep_amb_zz: u8 = 1;\n"
                     "const sweep_amb_zz: u8 = 2;\n")
        fp = os.path.join(work, f"{LANE}/tests/differential_misc.rs")
        with open(fp, "a", encoding="utf-8") as fh:
            fh.write("// oracle-pin: file=src/timing.rs "
                     "item=sweep_amb_zz hash=" + "0" * 64 + "\n")
        # P-mirror-dup: a MIRRORS row naming the ambiguous path
        # above (blocked: no copy claim, old side only). The dummy
        # hash never reads: several-matches fires first.
        fp = os.path.join(work, f"{LANE}/MIRRORS.toml")
        with open(fp, encoding="utf-8") as fh:
            mtext = fh.read()
        assert "\n[[mirrors]]\n" in mtext, "S2 mirror-dup anchor moved"
        if not mtext.endswith("\n"):
            mtext += "\n"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(mtext + "\n[[mirrors]]\n"
                     "# sweep probe: duplicate-path control (P-mirror-dup)\n"
                     'old_file = "src/timing.rs"\n'
                     'item = "sweep_amb_zz"\n'
                     'old_hash = "' + "0" * 64 + '"\n'
                     'state = "blocked"\n')
        # P-mirror-oldlit: one literal char inside a MIRRORS-rowed
        # old span (checker row 8). Fresh extraction re-resolves;
        # the recorded old hash must drift.
        fp = os.path.join(work, "src/discovery/scan/acquire.rs")
        text = open(fp, encoding="utf-8").read()
        old = '"capture /proc maps byte ceiling reached;'
        assert text.count(old) == 1, "S2 mirror-oldlit anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(
                old, '"capture /proc maps byte ceiling reacheD;'))
        # P-mirror-copydup: a second same-path copy item in the copy
        # file (module reopened at EOF). The dummy body never
        # reads: several-matches fires first on the copy side.
        fp = os.path.join(work, f"{LANE}/tests/differential_mountinfo.rs")
        with open(fp, "a", encoding="utf-8") as fh:
            fh.write("\nmod oracle_read {\n"
                     "    enum MountinfoStep {\n"
                     "        SweepDupZz,\n"
                     "    }\n"
                     "}\n")
        # P-mirror-norow: a verbatim copy of a pinned app item
        # (parse_stat) with no MIRRORS row. The copy text is read
        # from the app file at plant time so it stays verbatim.
        fp = os.path.join(work, "src/discovery/retained_member.rs")
        text = open(fp, encoding="utf-8").read()
        anchor = "fn parse_stat("
        assert text.count(anchor) == 1, "S2 mirror-norow anchor moved"
        start = text.index(anchor)
        depth = 0
        end = None
        for i, ch in enumerate(text[start:]):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = start + i + 1
                    break
        assert end is not None, "S2 mirror-norow span broken"
        body = text[start:end]
        assert "rfind" in body and "split_whitespace" in body, \
            "S2 mirror-norow body moved"
        fp = os.path.join(work, f"{LANE}/tests/differential_stat.rs")
        with open(fp, "a", encoding="utf-8") as fh:
            indented = "\n".join("    " + ln if ln.strip() else ln
                                 for ln in ("pub " + body).split("\n"))
            fh.write("\nmod oracle {\n" + indented + "\n}\n")
        # P-mirror-copyreloc: row 8's copy moves verbatim to another
        # lane file and the row follows it. File-binding must drift
        # (same tokens, other file); Leg B stays quiet (the moved
        # copy is twinned and rowed). The R19 pin above the moved
        # const stays: it targets the app item, which never moves.
        fp = os.path.join(work, f"{LANE}/tests/differential_maps.rs")
        text = open(fp, encoding="utf-8").read()
        const = ('    pub const MAPS_CEILING_REASON: &str =\n'
                 '        "capture /proc maps byte ceiling reached; '
                 'remaining mappings were not read";\n')
        assert text.count(const) == 1, "S2 copyreloc anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(const, ""))
        fp = os.path.join(work, f"{LANE}/tests/differential_misc.rs")
        with open(fp, "a", encoding="utf-8") as fh:
            fh.write("\nmod oracle {\n" + const + "}\n")
        fp = os.path.join(work, f"{LANE}/MIRRORS.toml")
        text = open(fp, encoding="utf-8").read()
        old = ('copy_file = "tests/differential_maps.rs"\n'
               'copy_item = "oracle::MAPS_CEILING_REASON"\n')
        assert text.count(old) == 1, "S2 copyreloc row anchor moved"
        with open(fp, "w", encoding="utf-8") as fh:
            fh.write(text.replace(
                old,
                'copy_file = "tests/differential_misc.rs"\n'
                'copy_item = "oracle::MAPS_CEILING_REASON"\n'))
        commit_scratch(work, "sweep2: unrowed syn reads + stale wrapper")
        facts2dir = tempfile.mkdtemp(prefix="mutsweep-s2-")
        facts2 = os.path.join(facts2dir, "facts.json")
        try:
            code, out = run_checker(work, dump=facts2)
            assert code != 0, "batch S2: checker stayed green!"
            s2_gaps = _s2_emit_gaps(work, facts2)
        finally:
            shutil.rmtree(facts2dir, ignore_errors=True)
        for p, sym, kind in [w for (_r, _f, _p, w) in probes]:
            assert any(ln.startswith("  - MISSING row for ")
                       and p in ln and f"`{sym}`" in ln and f"`{kind}`" in ln
                       for ln in out.splitlines()), f"batch S2: no MISSING for {p} {sym}"
        for sym, kind in S2_TOP_WANTS:
            assert any(ln.startswith("  - MISSING row for ")
                       and "src/run.rs" in ln and f"`{sym}`" in ln
                       and f"`{kind}`" in ln
                       for ln in out.splitlines()), \
                f"batch S2: no MISSING for run.rs {sym} {kind}"
        for sym in S2_TOP_UNPINNED:
            assert f"unpinned reader fn src/run.rs::{sym}" in out, \
                f"batch S2: no unpinned for {sym}"
        assert "unlisted libc call libc.sweep_unknown_fs_zz at" in out, \
            "batch S2: no unlisted-libc naming red"
        for sym, kind in S2_ATTR_WANTS:
            assert any(ln.startswith("  - MISSING row for ")
                       and "src/run.rs" in ln and f"`{sym}`" in ln
                       and f"`{kind}`" in ln
                       for ln in out.splitlines()), \
                f"batch S2: no MISSING for run.rs {sym} {kind}"
        assert "unlisted nix call nix.unistd.getpid at" in out, \
            "batch S2: no unlisted-nix naming red"
        for sym, kind in S2_ATTR_ABSENT:
            assert not any(ln.startswith("  - MISSING row for ")
                           and "src/run.rs" in ln and f"`{sym}`" in ln
                           and f"`{kind}`" in ln
                           for ln in out.splitlines()), \
                f"batch S2: test-attributed call surfaced for {sym} {kind}"
        for sym in S2_TOP_ABSENT_MISSING:
            assert not any(ln.startswith("  - MISSING row for ")
                           and f"`{sym}`" in ln
                           for ln in out.splitlines()), \
                f"batch S2: spurious MISSING for green twin {sym}"
        for sym in S2_TOP_FAIL_ONLY:
            assert not any(ln.startswith("  - MISSING row for ")
                           and f"`{sym}`" in ln
                           for ln in out.splitlines()), \
                f"batch S2: spurious MISSING for fail-only {sym}"
        for sym, kind in S2_CFG_ABSENT:
            assert not any(ln.startswith("  - MISSING row for ")
                           and "src/run.rs" in ln and f"`{sym}`" in ln
                           and f"`{kind}`" in ln
                           for ln in out.splitlines()), \
                f"batch S2: test-attributed call surfaced for {sym} {kind}"
        for sym, kind in S2_CFG_WANTS:
            assert any(ln.startswith("  - MISSING row for ")
                       and "src/run.rs" in ln and f"`{sym}`" in ln
                       and f"`{kind}`" in ln
                       for ln in out.splitlines()), \
                f"batch S2: no MISSING for product-after-block {sym} {kind}"
        n_unres = sum("libc.syscall(unresolved-number)" in ln
                      for ln in out.splitlines())
        assert n_unres == 5, \
            f"batch S2: want 5 unresolved-number failures, got {n_unres}"
        for kind in S2_SIBLING_WANTS:
            assert any(ln.startswith("  - MISSING row for ")
                       and "sweep_sib_zz" in ln and f"`{kind}`" in ln
                       for ln in out.splitlines()), \
                f"batch S2: sibling invisible for {kind}"
        assert "metered_task" in out and "has no read call" in out, \
            "batch S2: no §6a staleness red"
        assert "has no `oracle::stat_state_is_dead` call" in out, \
            "batch S2: no L3o comment-fake red"
        assert "has no `procfs::parse_stat` call" in out, \
            "batch S2: no L3n string-fake red"
        assert "status_fields_match_the_oracle" in out \
            and "resolves 2x" in out, \
            "batch S2: no L3t duplicate-test red"
        assert any("resolves 2x" in ln and ": pin " in ln
                   for ln in out.splitlines()), \
            "batch S2: no amb-pin red"
        assert any("resolves 2x" in ln and "old item " in ln
                   and "sweep_amb_zz" in ln
                   for ln in out.splitlines()), \
            "batch S2: no mirror-dup red"
        assert any("content drift" in ln and "MIRRORS.toml row 8:" in ln
                   for ln in out.splitlines()), \
            "batch S2: no mirror-oldlit red"
        assert any("resolves 2x" in ln and "copy item " in ln
                   and "MountinfoStep" in ln
                   for ln in out.splitlines()), \
            "batch S2: no mirror-copydup red"
        assert s2_gaps == sorted(S2_GAPS), \
            f"batch S2: gap table:\n{s2_gaps}\nwant:\n{sorted(S2_GAPS)}"
        assert any("content drift" in ln and "MIRRORS.toml row 8:" in ln
                   and "copy item " in ln
                   for ln in out.splitlines()), \
            "batch S2: no mirror-copyreloc red"
        print("batch S2: 53 red + 1 gap-table + 6 absence (6 old + "
              "19 top-level MISSING + 9 unpinned + 2 unlisted-libc + "
              "2 sibling + §6a stale + 2 cfg-product + 3 attr-product + "
              "1 unlisted-nix + 3 L3-header + 1 amb-pin + 3 mirror + "
              "1 gap-table + 1 fail-only + 4 cfg-absence + "
              "1 attr-absence)", flush=True)
    finally:
        cleanup()
        shutil.rmtree(os.path.join(root, LANE, "scripts", "__pycache__"),
                      ignore_errors=True)


def batch_cargo(root, select=None):
    p11 = os.environ.get("P11_LOCK", "/home/user/src/m/p11scope-ws/muse/bin/p11-lock")
    mutants = [
        ("C1", f"{LANE}/src/proc_dir.rs",
         "    if max_bytes == 0 || max_bytes > READ_RETAINED_MAX_BYTES {\n"
         "        return Err(ProcError::InvalidBound { bound: max_bytes });\n"
         "    }\n",
         "",
         ["retained_bound_refusals_match_the_oracle", "FAILED"]),
        ("C2", f"{LANE}/tests/differential_misc.rs",
         "        if max_bytes == 0 || max_bytes > 8 * 1024 * 1024 {\n"
         "            return Err(());\n"
         "        }\n",
         "",
         ["retained_bound_refusals_match_the_oracle", "FAILED"]),
    ]
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(BACKUP_META, "w", encoding="utf-8") as fh:
        fh.write(backup_head(root))
    todo = mutants if select is None else [mutants[i] for i in select]
    for _id, rel, old, new, markers in todo:
        p = os.path.join(root, rel)
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        assert text.count(old) == 1, f"{_id}: pattern not unique"
        with open(os.path.join(BACKUP_DIR, rel.replace("/", "_")),
                  "w", encoding="utf-8") as fh:
            fh.write(text)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text.replace(old, new))
        try:
            # No timeout: killing this call would abort a queued
            # p11-lock build slot, which the binding rules forbid.
            out = subprocess.run(
                [p11, "cargo", "test", "--locked", "-p", "scopekit-procfs",
                 "--test", "differential_misc",
                 "retained_bound_refusals_match_the_oracle"],
                cwd=root, capture_output=True, text=True,
            )
            combined = out.stdout + out.stderr
            assert out.returncode != 0, f"batch C: {_id} stayed green!"
            missing = [mk for mk in markers if mk not in combined]
            assert not missing, f"batch C: {_id} markers absent: {missing}"
            print(f"batch C: {_id} red", flush=True)
        finally:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(text)
            with open(p, encoding="utf-8") as fh:
                assert fh.read() == text, f"restore failed for {p}"


EMIT_GUARD_OLD = (
    "        # Fail closed like the verdict below: a broken extraction is a\n"
    "        # refusal, never a silently partial universe with exit 0.\n"
    "        if failures:\n"
    '            print(f"\\nFAIL: {len(failures)} problem(s)")\n'
    "            for f in failures:\n"
    '                print(f"  - {f}")\n'
    "            return 1\n"
)


def batch_emit_closed(cwd):
    # E (--emit-records fails closed): dropping the guard must turn a
    # broken-facts emission from a refusal (exit 1) into exit 0.
    p = os.path.join(cwd, CHECKER)
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    assert text.count(EMIT_GUARD_OLD) == 1, "E: guard shape moved"

    def emit():
        argv = ["python3", "-I", p, "--emit-records",
               "--facts", "/nonexistent-facts-zz.json", cwd]
        out = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                             timeout=300)
        return out.returncode, out.stdout + out.stderr
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text.replace(EMIT_GUARD_OLD, ""))
    try:
        code, combined = emit()
        assert code == 0, "batch E: guard-drop stayed nonzero!"
        assert "FAIL" not in combined, "batch E: guard-drop still refuses?!"
        print("batch E: guard-drop exits 0 on broken facts (bug present)",
              flush=True)
    finally:
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        with open(p, encoding="utf-8") as fh:
            assert fh.read() == text, "restore failed for E"
    code, combined = emit()
    assert code != 0 and "FAIL" in combined, \
        "batch E: pristine does not refuse broken facts!"
    print("batch E: 1/1 red (pristine refuses broken facts)", flush=True)


def parse_only(spec):
    """`A,B:i-j,C:k` -> [(name, select|None)]; ranges are inclusive."""
    out = []
    for part in spec.split(","):
        part = part.strip()
        assert part, "empty --only element"
        if ":" in part:
            name, rng = part.split(":", 1)
            if "-" in rng:
                lo, hi = rng.split("-", 1)
                sel = list(range(int(lo), int(hi) + 1))
            else:
                sel = [int(rng)]
            out.append((name.strip(), sel))
        else:
            out.append((part, None))
    return out


def run_selected(cwd, selection):
    lists = {"F1": F1, "R3": R3, "G": G, "T": T, "T12": T12, "D1": D1,
             "D1F": D1F, "D1F9": d1f9_mutants(cwd), "AT": AT, "D2": D2,
             "D2F": D2F, "D2G": D2G, "M": M, "O": O}
    ran = []
    for name, select in selection:
        if name in lists:
            mutants = lists[name]
            if select is not None:
                mutants = [mutants[i] for i in select]
                name = f"{name}:{select[0]}-{select[-1]}"
            batch(name, mutants, cwd)
            if name == "O":
                batch_o_drift(cwd)
        elif name == "Q":
            batch_equiv(cwd, select)
        elif name == "MT":
            assert select is None, "MT takes no slice"
            batch_mirror(cwd)
        elif name == "DUP":
            assert select is None, "DUP takes no slice"
            batch_dup(cwd)
        elif name == "E":
            assert select is None, "E takes no slice"
            batch_emit_closed(cwd)
        elif name == "C":
            batch_cargo(cwd, select)
        elif name == "S":
            assert select is None, "S takes no slice"
            batch_src(cwd)
        elif name == "S2":
            assert select is None, "S2 takes no slice"
            batch_src2(cwd)
        else:
            raise AssertionError(f"unknown batch {name}")
        ran.append(name)
    print(f"sweep: selected batches red: {' '.join(ran)}")


def main():
    global FACTS, SCRATCH_COPY, SCRATCH_DIR
    cwd = root()
    delta_only = "--delta-only" in sys.argv[1:]
    SCRATCH_COPY = "--scratch-copy" in sys.argv[1:]
    SCRATCH_DIR = next((a.split("=", 1)[1] for a in sys.argv[1:]
                        if a.startswith("--scratch-dir=")), None)
    only_spec = next((a.split("=", 1)[1] for a in sys.argv[1:]
                      if a.startswith("--only=")), None)
    facts_arg = next((a.split("=", 1)[1] for a in sys.argv[1:]
                      if a.startswith("--facts=")), None)
    # Crash recovery: backups are keyed by HEAD. If HEAD moved since the
    # backup (committed work, not mutants), or the backups predate the
    # keying, they are stale and must be discarded, never restored over
    # the new content.
    meta_head = None
    if os.path.isfile(BACKUP_META):
        with open(BACKUP_META, encoding="utf-8") as fh:
            meta_head = fh.read().strip()
    if os.path.isdir(BACKUP_DIR) and meta_head != backup_head(cwd):
        print("discarding stale sweep backups (HEAD moved since)")
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    recover = ((CALLERS, CHECKER, MIRRORS) + ORACLE_TESTS
               + (PROBE_ORACLE, f"{LANE}/src/proc_dir.rs"))
    for rel in recover:
        bp = os.path.join(BACKUP_DIR, rel.replace("/", "_"))
        if os.path.isfile(bp):
            with open(bp, encoding="utf-8") as fh:
                bak = fh.read()
            with open(os.path.join(cwd, rel), encoding="utf-8") as fh:
                cur = fh.read()
            if cur != bak:
                print(f"restoring {rel} from a previous interrupted run")
                with open(os.path.join(cwd, rel), "w", encoding="utf-8") as fh:
                    fh.write(bak)
    if only_spec is not None:
        selection = parse_only(only_spec)
        replay = {"F1", "R3", "G", "T", "T12", "D1", "D1F", "D1F9",
                  "AT", "D2", "D2F", "D2G", "M", "O", "Q", "MT"}
        # Fresh-only selections (S/S2/DUP/E/C) never touch FACTS and
        # self-guard (clean-tree or pattern asserts); skip the baseline
        # run so a scratch export plus fresh extraction fits one call.
        if not any(name in replay for name, _sel in selection):
            run_selected(cwd, selection)
            return
        if facts_arg is not None:
            FACTS = facts_arg
            code, _out = run_checker(cwd, facts=FACTS)
            assert code == 0, \
                "tree must be green before the sweep (restore leftovers?)"
        else:
            FACTS = os.path.join(tempfile.mkdtemp(prefix="mutsweep-facts-"),
                                 "facts.json")
            code, _out = run_checker(cwd, dump=FACTS)
            assert code == 0, \
                "tree must be green before the sweep (restore leftovers?)"
        try:
            run_selected(cwd, selection)
        finally:
            if facts_arg is None:
                shutil.rmtree(os.path.dirname(FACTS), ignore_errors=True)
        return
    if delta_only:
        FACTS = os.path.join(tempfile.mkdtemp(prefix="mutsweep-facts-"), "facts.json")
        code, _out = run_checker(cwd, dump=FACTS)
        assert code == 0, "tree must be green before the sweep (restore leftovers?)"
        for name, mutants in (("D1", D1), ("D1F", D1F),
                              ("D1F9", d1f9_mutants(cwd)), ("AT", AT),
                              ("D2", D2), ("D2F", D2F), ("D2G", D2G),
                              ("M", M)):
            batch(name, mutants, cwd)
        batch_mirror(cwd)
        batch_equiv(cwd)
        batch_src2(cwd)
        batch_emit_closed(cwd)
        batch_cargo(cwd)
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
        shutil.rmtree(os.path.dirname(FACTS), ignore_errors=True)
        print("sweep: all delta mutants red (Q stays green)")
        return
    code, _out = run_checker(cwd)
    assert code == 0, "tree must be green before the sweep (restore leftovers?)"
    batch("F1", F1, cwd)
    batch("R3", R3, cwd)
    batch("G", G, cwd)
    batch("T", T, cwd)
    batch("T12", T12, cwd)
    batch_dup(cwd)
    if "--skip-src" in sys.argv[1:]:
        print("sweep: src batch skipped (--skip-src)")
        return
    batch_src(cwd)
    shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    print("sweep: all mutants red")


if __name__ == "__main__":
    main()

