#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep for the CALLERS.md closure check (fix round 4).

Each mutant must make `scripts/check-callers.py` fail (red). Batches
F1/R3/G/T/T12/DUP mutate CALLERS.md or the checker in the working
tree (backup/restore, verified); batch S adds unrowed reads to a
throwaway worktree from a clean HEAD (the committed candidate) and
expects exactly the new MISSING rows. Run:
`python3 -I scripts/mutation-sweep.py` (about 10 minutes, 7 checker
runs); `--skip-src` skips batch S on a dirty tree. Exit 0 iff every
mutant is red.
"""
import os
import shutil
import subprocess
import sys
import tempfile

LANE = "crates/shared/scopekit-procfs"
CALLERS = f"{LANE}/CALLERS.md"
CHECKER = f"{LANE}/scripts/check-callers.py"


def root():
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def run_checker(cwd):
    out = subprocess.run(
        ["python3", "-I", os.path.join(cwd, CHECKER), cwd],
        cwd=cwd, capture_output=True, text=True,
    )
    return out.returncode, out.stdout + out.stderr


def apply(path, old, new, count=1):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    found = text.count(old)
    assert found == count, f"{path}: pattern {found}x, want {count}x: {old[:70]!r}"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.replace(old, new))


BACKUP_DIR = os.path.join(tempfile.gettempdir(), "mutsweep-backup")


def batch(name, mutants, cwd):
    """mutants: (id, path-rel, old, new, [markers]). One checker run."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    backups = {}
    for _id, rel, _o, _n, _m in mutants:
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
        code, out = run_checker(cwd)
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
     "`src/discovery/caller_registry.rs:764` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     "`src/discovery/caller_registry.rs:764` | `status_nspid` | `exact:parse_nspid` | `status::parse_nspid` | - | IN |",
     ["caller_registry.rs:764", "needs"]),
    ("M05", CALLERS,
     "`src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `status_fields_match_the_oracle:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     "`src/pidns.rs:185` | `parse_nspid` | `exact:parse_nspid` | `status::parse_nspid` | `nonexistent_test_xyz:oracle::parse_nspid:procfs::parse_nspid` | IN |",
     ["pidns.rs:185", "not allowed"]),
    ("M06", CALLERS,
     "`src/process.rs:2248` | `tgid_of` | `exact:Tgid-strip` | `status::status_tgid` | `status_fields_match_the_oracle:oracle::status_tgid:procfs::status_tgid` | IN |",
     "`src/process.rs:2248` | `tgid_of` | `exact:Tgid-strip` | `status::status_tgid` | `io_bytes_match_the_oracle_including_the_colon_rule:oracle::parse_io_bytes:procfs::parse_io_bytes` | IN |",
     ["process.rs:2248", "not allowed"]),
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
     "`src/discovery/identity.rs:1378` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstat`",
     "`src/discovery/identity.rs:1378` | `filesystem_without_unique_inodes_metered` | `exact:metered-fstat` | `metered::fstatfs`",
     ["identity.rs:1378", "R3"]),
    ("M09", CALLERS,
     "`src/process/metered_io.rs:529` | `<top>` | `exact:Statx-def` | `metered::Statx`",
     "`src/process/metered_io.rs:529` | `<top>` | `exact:Statx-def` | `metered::MAX_ROW_BYTES`",
     ["metered_io.rs:529", "R3"]),
    ("M10", CALLERS,
     "`src/discovery/engine.rs:10075` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_stat` | `str_parsers_match_the_oracle_on_corpus_and_generated:oracle::task_triple:procfs::parse_stat` | IN |",
     "`src/discovery/engine.rs:10075` | `newcomer_arrival_possible` | `exact:stat-frame` | `stat::parse_task_state` | `byte_framers_match_the_oracle_including_non_utf8:oracle::parse_task_state:procfs::parse_task_state` | IN |",
     ["engine.rs:10075", "not allowed"]),
    ("M11", CALLERS,
     "`src/discovery/retained_member.rs:533` | `open_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry`",
     "`src/discovery/retained_member.rs:533` | `open_relative` | `call:libc-openat:unknown` | `proc_dir::ProcDir::open_entry_follow`",
     ["retained_member.rs:533", "no R3 rule"]),
    ("M12", CALLERS,
     "`src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry_dir`",
     "`src/discovery/retained_member.rs:401` | `open_map_files_dir_with_opener` | `exact:open_relative-retained` | `proc_dir::ProcDir::open_entry`",
     ["retained_member.rs:401", "R3"]),
    ("M13", CALLERS,
     "`src/discovery/scan.rs:548` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_with`",
     "`src/discovery/scan.rs:548` | `read_mountinfo_with` | `exact:MountinfoBound-variant` | `mountinfo::read_mountinfo_resumable_with`",
     ["scan.rs:548", "R3"]),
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
     "`src/process/metered_io.rs:274` | `find_line` | `exact:find_line` | `metered::find_line` | - | IN |",
     "`src/process/metered_io.rs:274` | `find_line` | `exact:find_line` | `metered::find_line` | `parse_maps_matches_the_oracle:oracle::parse_maps:procfs::parse_maps` | IN |",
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
     ["scan.rs:917", "R3"]),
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
     ["leader_exit.rs:525", "retained_member.rs:533", "process.rs:1539"]),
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


def batch_src(root):
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
    assert status.stdout.strip() == "", \
        f"batch S needs a clean tree (commit first): {status.stdout.strip()[:200]}"
    import sys as _sys
    _sys.path.insert(0, os.path.join(root, f"{LANE}/scripts"))
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "cc", os.path.join(root, CHECKER))
    cc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cc)
    work = tempfile.mkdtemp(prefix="mutsweep-")
    subprocess.run(["git", "worktree", "add", "--detach", work, "HEAD"],
                   cwd=root, check=True, capture_output=True, text=True)
    try:
        probes = [
            ("src/discovery/engine.rs", "maps_is_empty",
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
        subprocess.run(["git", "add", "-A"], cwd=work, check=True,
                       capture_output=True)
        subprocess.run(
            ["git", "-c", "user.email=sweep@test", "-c", "user.name=sweep",
             "commit", "-qm", "sweep: unrowed reads"], cwd=work, check=True,
            capture_output=True)
        code, out = run_checker(work)
        assert code != 0, "batch S: checker stayed green!"
        # Line numbers shift under insertion; match (file, sym, kind).
        want = [
            ("src/discovery/engine.rs", "maps_is_empty",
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
        subprocess.run(["git", "worktree", "remove", "--force", work],
                       cwd=root, capture_output=True)
        # Importing the checker writes __pycache__; leave no dirt.
        shutil.rmtree(os.path.join(root, LANE, "scripts", "__pycache__"),
                      ignore_errors=True)


def main():
    cwd = root()
    for rel in (CALLERS, CHECKER):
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

