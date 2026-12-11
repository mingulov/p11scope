# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-procfs (fix round 2, F1 class).

Verifies that the caller inventory lists every in-tree production
`/proc` reader/parser and cites only real sites:

1. HYGIENE: no worktree changes outside `crates/shared/scopekit-procfs/`
   (CALLERS.md line numbers are base-relative; the lane forbids touching
   product source, so the worktree must match base there).
2. MARKERS EXIST: every `` `path:line` `` marker in CALLERS.md §§1-8
   resolves (path exists, line in range). Catches wrong paths.
3. EXACT (strict both ways, stable sort): for every replaced symbol or
   ported shape in EXACT_PATTERNS, the production grep hits must equal
   the markers cited on PORTED/SERVED/SHAPE rows. Missing hits are
   uninventoried call sites; extra markers are invented rows.
4. COVERAGE: every production hit of the broad FUZZY_PATTERNS battery
   must share its enclosing function with at least one marker (any
   non-TEST disposition). Catches readers no exact pattern names
   (opendir censuses, indirect link closures, mem/map_files/root opens…).
5. TEST BLANKET: every file with test-classified battery hits must match
   a TEST-row file pattern, unless all its test hits sit in inline test
   spans (reported for eyeball).

Disposition tokens are the row's last cell, first word: PORTED, SERVED,
SHAPE, STAYS, OUT, TEST, NOT. Rows the parser cannot classify fail loudly.

Usage: check-callers.py [REPO_ROOT]   (default: git toplevel)
Exit 0 iff every check passes. Deterministic output (stable sorts).
"""
import fnmatch
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-procfs"
CALLERS = f"{LANE_DIR}/CALLERS.md"

# Sections parsed as inventory (§1-§8; method/deltas/findings/API ignored).
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8}

# ---------------------------------------------------------------------------
# Exact layer: replaced symbols + ported shapes.
# Each entry: (label, regex). A hit is `path:line` of a matching
# production line (comments, `use` lines and test spans excluded).
# Types/traits/consts use def-anchored patterns; their uses are covered
# by the enclosing-function rule. Enum-variant paths are included only
# for in-tree enums the crate ports (MountinfoStep, LinkRead, NativeOp).
# ---------------------------------------------------------------------------
EXACT_PATTERNS = [
    # stat module
    ("read_stat_bytes", r"\bread_stat_bytes\b"),
    ("stat_pair_from_stat", r"\bstat_pair_from_stat\b"),
    ("start_time_from_stat", r"\bstart_time_from_stat\b"),
    ("stat_flags_from_stat_text", r"\bstat_flags_from_stat_text\b"),
    ("stat_state_is_dead", r"\bstat_state_is_dead\b"),
    ("stat_state_live_word", r"\bstat_state_live_word\b"),
    ("PF_KTHREAD", r"\bPF_KTHREAD\b"),
    ("PF_EXITING", r"\bPF_EXITING\b"),
    ("stat-frame", "rfind\\('\\)'\\)|rsplit_once\\('\\)'|rsplit_once\\(\"\\) \"\\)|rposition\\([^)]*b'\\)'"),
    ("parse_stat", r"\bparse_stat\b"),
    ("parse_task_state", r"\bparse_task_state\b"),
    ("parse_task_start", r"\bparse_task_start\b"),
    ("parse_stat_cpu_ms", r"\bparse_stat_cpu_ms\b"),
    ("parse_statm_rss_kb", r"\bparse_statm_rss_kb\b"),
    # status module
    ("parse_nspid", r"\bparse_nspid\b"),
    ("nspid_is_container_init", r"\bnspid_is_container_init\b"),
    ("nspid_field", r"\bnspid_field\b"),
    ("parse_status_hwm_kb", r"\bparse_status_hwm_kb\b"),
    ("parse_io_bytes", r"\bparse_io_bytes\b"),
    ("self_rss_hwm_kb", r"\bself_rss_hwm_kb\b"),
    ("Tgid-strip", r'strip_prefix\("Tgid:"'),
    ("CapEff-strip", r'strip_prefix\("CapEff:"'),
    ("Seccomp-strip", r'strip_prefix\("Seccomp:"'),
    ("Seccomp_filters-strip", r'strip_prefix\("Seccomp_filters:"'),
    ("Threads-strip", r'strip_prefix\("Threads:"'),
    # maps module
    ("parse_maps", r"\bparse_maps\b"),
    ("executable_file_keys", r"\bexecutable_file_keys\b"),
    ("MapIndex::new", r"MapIndex::new"),
    ("mapped_path", r"fn\s+mapped_path\b|[^_.a-zA-Z]mapped_path\s*\("),
    ("ObjectKey::of", r"ObjectKey::of"),
    ("Device::from_kdev", r"Device::from_kdev"),
    ("Device::to_kdev", r"Device::to_kdev"),
    ("maps-resolve", r"(fn\s+resolve\s*\(\s*maps\s*:|[^_:a-zA-Z]resolve\s*\(&(maps|m|entries)\b)"),
    ("maps-types-def", r"(struct|enum)\s+(MapEntry|ObjectKey|Device|MapIndex|Resolved|MappedPath|InvalidMapSnapshot)\b",
     r"^crates/manifest/src/maps\.rs$"),
    ("maps-reexport", r"pub\s+use\s+.*maps::"),
    # maps_read module
    ("read_maps_with_limits", r"\bread_maps_with_limits\b"),
    ("read_maps_bytes_with_buffers", r"\bread_maps_bytes_with_buffers\b"),
    ("read_maps_or_refuse_with_buffers", r"\bread_maps_or_refuse_with_buffers\b"),
    ("read_maps_or_refuse", r"\bread_maps_or_refuse\b"),
    ("read_maps_checked", r"\bread_maps_checked\b"),
    ("read_self_maps_key_for_reader", r"\bread_self_maps_key_for_reader\b"),
    ("read_self_maps_key_for", r"\bread_self_maps_key_for\b"),
    ("parse_probed_maps_line", r"\bparse_probed_maps_line\b"),
    ("maps-budget-types-def", r"(struct|enum|trait)\s+(MapsReadLimits|MapsReadBuffers|MapsReadBudget|UnboundedMapsBudget|ProbeBudget|UnboundedProbeBudget)\b"),
    ("maps-consts-def", r"\bMAX_MAPS_BYTES\s*[:=]|\bMAX_MAP_ENTRIES\s*[:=]|\bMAPS_CEILING_REASON\s*[:=]|\bMAPS_ENTRY_CEILING_REASON\s*[:=]"),
    # mountinfo module
    ("read_mountinfo_with", r"\bread_mountinfo_with\b"),
    ("read_mountinfo_resumable_with", r"\bread_mountinfo_resumable_with\b"),
    ("read_mountinfo_resumable", r"\bread_mountinfo_resumable\b"),
    ("read_mountinfo", r"\bread_mountinfo\b"),
    ("read_mountinfo_pass", r"\bread_mountinfo_pass\b"),
    ("scan_mountinfo_segment", r"\bscan_mountinfo_segment\b"),
    ("drain_mountinfo_segment", r"\bdrain_mountinfo_segment\b"),
    ("mountinfo_stop_parks", r"\bmountinfo_stop_parks\b"),
    ("unescape_mountinfo_field", r"\bunescape_mountinfo_field\b"),
    ("unescape_mountinfo", r"\bunescape_mountinfo\b"),
    ("overlay_row_for", r"\boverlay_row_for\b"),
    ("overlay_upperdir", r"\boverlay_upperdir\b"),
    ("overlay_lowerdirs", r"\boverlay_lowerdirs\b"),
    ("lower_candidates_from_mountinfo", r"\blower_candidates_from_mountinfo\b"),
    ("lower_rooted_candidates_from_mountinfo", r"\blower_rooted_candidates_from_mountinfo\b"),
    ("upper_candidate_from_mountinfo", r"\bupper_candidate_from_mountinfo\b"),
    ("upper_rooted_candidate_from_mountinfo", r"\bupper_rooted_candidate_from_mountinfo\b"),
    ("mount_super_options_for_tmpfs_device", r"\bmount_super_options_for_tmpfs_device\b"),
    ("mount_super_options", r"\bmount_super_options\b"),
    ("tmpfs_row_super_options_for_device", r"\btmpfs_row_super_options_for_device\b"),
    ("parse_mount_identity", r"\bparse_mount_identity\b"),
    ("fd_mount_id", r"\bfd_mount_id\b"),
    ("MountinfoProgress-use", r"MountinfoProgress::(default|bytes_read|held_bytes)|\.bytes_read\(\)|\.held_bytes\(\)"),
    ("Mountinfo-types-def", r"(struct|enum)\s+(MountinfoProgress|MountinfoStep|MountinfoUtf8|MountinfoBound)\b"),
    ("MountinfoStep-variant", r"MountinfoStep::(Complete|LegReached|Stopped)\b"),
    ("mountinfo-consts-def", r"\bMAX_MOUNTINFO_BYTES\s*[:=]|\bMAX_MOUNTINFO_ENTRIES\s*[:=]|\bMOUNTINFO_STRIDE\s*[:=]|\bMOUNTINFO_BYTE_STRIDE\s*[:=]|\bREAD_CHUNK\s*[:=]|\bMOUNTINFO_CEILING_REASON\s*[:=]|\bMOUNTINFO_ENTRY_CEILING_REASON\s*[:=]"),
    # metered module
    ("MeteredFile-open", r"MeteredFile::(open|directory)\b"),
    ("find_line", r"\bfind_line\b"),
    ("read_record", r"\bread_record\b"),
    ("readlink_once", r"\breadlink_once\b"),
    ("poll_ready_once", r"\bpoll_ready_once\b"),
    ("metered-fstat", r"metered_io::fstat|fn\s+fstat\b"),
    ("pread_once", r"\bpread_once\b"),
    ("fstatfs", r"metered_io::fstatfs|fn\s+fstatfs\b"),
    ("stat_path", r"\bstat_path\b"),
    ("statx_path", r"\bstatx_path\b"),
    ("dirent_names", r"\bdirent_names\b"),
    ("pid_absent", r"\bpid_absent\b"),
    ("metered_start_time", r"\bmetered_start_time\b"),
    ("Unproven-ctor", r"Unproven::(new|invalid)\b"),
    ("Unproven-routing", r"\.(denied|entry_absent|io_error)\(\)"),
    ("metered-native", r"(metered_io::native|[^_a-zA-Z]native\()"),
    ("c_path-def", r"fn\s+c_path\b"),
    ("Statx-def", r"struct\s+Statx\b"),
    ("LinkRead-variant", r"LinkRead::(Target|Unknown)\b"),
    ("NativeOp-variant", r"NativeOp::[A-Za-z]+\b"),
    ("MAX_ROW_BYTES-def", r"\bMAX_ROW_BYTES\s*[:=]"),
    # fdinfo module
    ("fdinfo-mntid-strict", r'strip_prefix\("mnt_id:\\t"\)'),
    ("fdinfo-mntid-trim", r'strip_prefix\("mnt_id:"\)'),
    ("fdinfo-Pid", r'strip_prefix\("Pid:"\)'),
    # cgroup module
    ("read_cgroup_text", r"\bread_cgroup_text\b"),
    ("parse_cgroup_v2_relative", r"\bparse_cgroup_v2_relative\b"),
    ("cgroup-0sep", r'"0::'),
    # ns module
    ("parse_pid_ns_link", r"\bparse_pid_ns_link\b"),
    ("parse_user_ns_link", r"\bparse_user_ns_link\b"),
    # proc_dir module
    ("open_proc_dir", r"\bopen_proc_dir\b"),
    ("relative_proc_open", r"\brelative_proc_open\b"),
    ("open_relative", r"\bopen_relative\b"),
    ("open_follow_relative", r"\bopen_follow_relative\b"),
    ("open_maps", r"\bopen_maps\b"),
    ("read_relative", r"\bread_relative\b"),
    ("read_relative_io", r"\bread_relative_io\b"),
]

# ---------------------------------------------------------------------------
# Coverage layer: every production line that NAMES a /proc-/sys-domain object
# must share its enclosing function with a cited marker. Paths are the ground
# truth of /proc-domain work: a genuine reader names its object via a literal,
# a format!, or a tracked constructor (the last is exact-covered). Generic
# readers taking a passed-in path are not /proc readers. Comment/doc lines
# and `use` lines are excluded up front; MESSAGE_EXCLUSIONS names the
# reviewed noise classes with reasons.
# ---------------------------------------------------------------------------
_COVER_TOKENS = "|".join([
    r"/proc", r"/sys", r"fdinfo", r"mountinfo", r"meminfo", r"/task/", r"/maps",
    r"/status", r"/stat", r"/cmdline", r"/comm", r"/exe", r"/cgroup", r"/mounts",
    r"self/maps", r"self/status", r"self/stat", r"self/task", r"self/mountinfo",
    r"smaps", r"wchan", r"schedstat", r"mountstats", r"diskstats",
])
COVER_QUOTED = re.compile(r'"[^"\n]*?(?:' + _COVER_TOKENS + r")")
COVER_IDENT = re.compile(
    r"\b(self_maps|self_status|proc_dir|ProcDir|read_proc_\w+|parse_proc_\w+|"
    r"proc_path|proc_pid_dir|maps_path|status_path|stat_path)\b")

# Fuzzy layer: retained for the TEST-blanket scan only (test files use inline
# readers the exact list misses; attribution there is whole-file via globs).
FUZZY_PATTERNS = [
    ("proc-literal", r'"/proc'),
    ("proc-root-param", r"proc_root|ProcRoot|proc-root"),
    ("dir-ops", r"\b(opendir|readdir|closedir|dirfd|getdents(64)?)\b"),
    ("link-ops", r"\bread_link\b|readlink"),
    ("meta-ops", r"\b(metadata|symlink_metadata)\b"),
    ("open-verbs", r"File::open|\.open\(|openat\(|OpenOptions"),
    ("stat-verbs", r"\b(statx|statfs|fstat)\b|::stat\(|libc::stat\b"),
    ("fd-census", r"/proc/self/fd|/proc/\{[^}]*\}/fd"),
    ("task-entries", r"/task/|/task\""),
    ("proc-entries", r"/(maps|stat|status|mountinfo|mounts|fdinfo|cgroup|exe|mem|cmdline|comm|io|statm|ns|root|attr|sys)(\"|/|\b)"),
    ("sys-entries", r"/proc/sys|/proc/(meminfo|filesystems|uptime|loadavg|pid_max|config\.gz)|smaps_rollup|timens_offsets|cgroup\.procs"),
    ("entry-names", r'c"(stat|status|maps|mountinfo|task|fdinfo|exe|mem)"'),
]

def strip_line_comment(text):
    """Cut a trailing // comment (quote-parity aware; approximates strings)."""
    idx = text.find("//")
    while idx != -1:
        before = text[:idx]
        if before.count('"') % 2 == 0 and "://" not in before[-4:]:
            return before
        idx = text.find("//", idx + 2)
    return text


# Reviewed noise exclusions for the fuzzy layer (pattern, reason).
# (Comment/doc lines and `use` lines are already excluded by is_noise.)
MESSAGE_EXCLUSIONS = [
    (r"\.contains\(.*/proc", "message assertions about paths, not reads"),
    (r'assert.*"/proc.*(gone|missing|reaches|reached|not in|like|\+0x)', "test message text"),
    (r'object_path:\s*"/proc', "fixture object paths in tests"),
    (r"concat!\(.*/proc", "test path builders"),
    (r"/proc/self/fd/\d", "fake fd numbers in test messages"),
    (r"e2e|fixture|Fixture|Mock|mock", "test scaffolding mentions"),
]

TEST_PATH = re.compile(r"test|/tests/|^tests/|d4_.*_cells\.rs$|test_subject\.rs$")


def tokenize(text):
    i, n, line = 0, len(text), 0
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth_c = 1
            i += 2
            while i < n and depth_c:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth_c += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth_c -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 1
        elif c == "r" and i + 1 < n and text[i + 1] in "#\"":
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                closer = '"' + "#" * hashes
                k = text.find(closer, j)
                if k == -1:
                    line += text[j:].count("\n")
                    i = n
                else:
                    line += text[j:k].count("\n")
                    i = k + len(closer)
            else:
                i += 1
        elif c == "'" and i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
            i += 1
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
        elif c in "{}":
            yield (c, line)
            i += 1
        else:
            i += 1


class FileModel:
    def __init__(self, root, path):
        self.path = path
        with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
            self.text = fh.read()
        self.lines = self.text.split("\n")
        toks = list(tokenize(self.text))
        self.depth_at = [0] * (len(self.lines) + 1)
        d, ti = 0, 0
        for ln in range(len(self.lines)):
            while ti < len(toks) and toks[ti][1] < ln:
                d += 1 if toks[ti][0] == "{" else -1
                ti += 1
            self.depth_at[ln] = max(d, 0)
        # depth-0 items + test spans
        self.test_spans = []
        items = []
        pending_cfg = False
        for i, line in enumerate(self.lines):
            stripped = line.strip()
            if self.depth_at[i] != 0:
                continue
            if stripped.startswith("#[test]"):
                pending_cfg = True
            else:
                mcfg = re.match(r"#\[cfg\((.*)\)\]", stripped)
                if (
                    mcfg
                    and re.search(r"(?<![a-z_])test(?![a-z_])", mcfg.group(1))
                    and "not(test)" not in mcfg.group(1).replace(" ", "")
                ):
                    pending_cfg = True
            m = re.match(r"(pub(\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)", stripped)
            if m and not stripped.startswith("//"):
                items.append((i, "mod", m.group(3), pending_cfg))
                pending_cfg = False
            elif re.match(
                r"(pub(\([^)]*\))?\s+)?(fn|struct|enum|trait|impl|const|static|type|macro_rules!|use|extern)\b",
                stripped,
            ) and not stripped.startswith("//"):
                items.append((i, "item", "", pending_cfg))
                pending_cfg = False
        for idx, (start, kind, name, cfg) in enumerate(items):
            end = items[idx + 1][0] - 1 if idx + 1 < len(items) else len(self.lines) - 1
            if cfg or (kind == "mod" and "test" in name):
                self.test_spans.append((start + 1, end + 1))
        # `use` statement spans (possibly multi-line): imports are not reads.
        self.use_spans = []
        for m in re.finditer(
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\b[^;]*;", self.text
        ):
            start = self.text.count("\n", 0, m.start()) + 1
            end = self.text.count("\n", 0, m.end()) + 1
            self.use_spans.append((start, end))
        # enclosing-fn index: fn spans at any depth (comment lines excluded
        # so doc examples cannot shadow the real enclosing function)
        self.fn_spans = []  # (name, start1, end1)
        for m in re.finditer(r"fn\s+([A-Za-z0-9_]+)\s*(?:<[^;{}]*>)?\s*\(", self.text):
            lno = self.text.count("\n", 0, m.start())
            if self.lines[lno].strip().startswith("//"):
                continue
            self.fn_spans.append((m.group(1), lno + 1, None))
        # resolve ends: next fn start with depth <= this fn's depth, else EOF region
        ordered = sorted(self.fn_spans, key=lambda s: s[1])
        resolved = []
        for idx, (name, start, _) in enumerate(ordered):
            start_depth = self.depth_at[start - 1] if start - 1 < len(self.depth_at) else 0
            end = len(self.lines)
            for j in range(idx + 1, len(ordered)):
                _, other_start, _ = ordered[j]
                if self.depth_at[other_start - 1] <= start_depth:
                    end = other_start - 1
                    break
            resolved.append((name, start, end))
        self.fn_spans = resolved
        # `#[cfg(test)]` statements nested inside functions (depth-0 items
        # are handled above): the attributed statement is test code. A
        # nested `fn` attributes its whole span; anything else attributes
        # the next non-blank line only.
        for i, line in enumerate(self.lines):
            if not line.strip().startswith("#[cfg(test)]"):
                continue
            self.test_spans.append((i + 1, i + 1))
            if self.depth_at[i] == 0:
                continue
            j = i + 1
            while j < len(self.lines) and not self.lines[j].strip():
                j += 1
            if j >= len(self.lines):
                continue
            mfn = re.match(r"(pub(\([^)]*\))?\s+)?fn\s+([A-Za-z0-9_]+)", self.lines[j].strip())
            if mfn:
                for _name, start, end in self.fn_spans:
                    if start == j + 1:
                        self.test_spans.append((start, end))
                        break
                else:
                    self.test_spans.append((j + 1, j + 1))
            else:
                self.test_spans.append((j + 1, j + 1))

    def is_test_line(self, lno):
        if TEST_PATH.search(self.path):
            return True
        return any(s <= lno <= e for s, e in self.test_spans)

    def enclosing_fn(self, lno):
        best = None
        for name, start, end in self.fn_spans:
            if start <= lno <= end and (best is None or start >= best[1]):
                best = (name, start, end)
        if best:
            return f"{best[0]}:{best[1]}-{best[2]}"
        return f"<top>:{lno}"


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []

    def fail(msg):
        failures.append(msg)

    # --- 0. base SHA + hygiene -------------------------------------------
    callers_path = os.path.join(root, CALLERS)
    try:
        callers_text = open(callers_path).read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    mbase = re.search(r"Base:\s*`([0-9a-f]{7,40})`", callers_text)
    base = mbase.group(1) if mbase else None
    print(f"base: {base or 'UNPARSED'}")
    if not base:
        fail("CALLERS.md header does not state Base: `<40-hex>`")
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True
    )
    outside = [
        line for line in status.stdout.splitlines()
        if line and not line[3:].startswith(LANE_DIR + "/")
    ]
    # Cargo.toml/Cargo.lock deltas are the lane's committed member line;
    # anything else outside the lane breaks base-pinning.
    outside = [l for l in outside if l[3:] not in ("Cargo.toml", "Cargo.lock")]
    if outside:
        fail(f"worktree dirt outside {LANE_DIR}/ breaks base-pinning: {outside[:5]}")
    else:
        print("hygiene: worktree matches base outside lane")

    # --- 1. parse CALLERS.md markers --------------------------------------
    markers = []  # (path, line|None, disposition, rowno)
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        disp = cells[-1].split()[0].rstrip(":,;") if cells[-1].split() else ""
        if disp not in ("PORTED", "SERVED", "SHAPE", "STAYS", "OUT", "TEST", "NOT"):
            fail(f"CALLERS.md:{rowno}: unparseable disposition {cells[-1][:40]!r}")
            continue
        found = re.findall(r"`([^`]+)`", cells[0])
        if not found:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        for mark in found:
            if mark.count(":") >= 1 and mark.rsplit(":", 1)[1].isdigit():
                p, lno = mark.rsplit(":", 1)
                if not re.match(r"^(?:src|crates|tests)/[^*?\s]+$", p):
                    fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
                    continue
                markers.append((p, int(lno), disp, rowno))
            elif "*" in mark or "?" in mark:
                if disp != "TEST":
                    fail(f"CALLERS.md:{rowno}: glob marker needs TEST disposition")
                    continue
                markers.append((mark, None, disp, rowno))
            elif re.match(r"^(?:src|crates|tests)/\S+$", mark):
                if disp not in ("TEST", "OUT"):
                    fail(f"CALLERS.md:{rowno}: bare path marker needs TEST/OUT disposition")
                    continue
                markers.append((mark, None, disp, rowno))
            else:
                fail(f"CALLERS.md:{rowno}: unparseable marker {mark!r}")
                continue
    print(f"markers: {len(markers)}")

    # --- 2. existence -------------------------------------------------------
    for path, lno, _disp, rowno in markers:
        full = os.path.join(root, path)
        if "*" in path or "?" in path:
            continue
        if not os.path.isfile(full):
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        if lno is not None:
            with open(full, encoding="utf-8", errors="replace") as fh:
                nlines = sum(1 for _ in fh)
            if lno < 1 or lno > nlines:
                fail(f"CALLERS.md:{rowno}: line {lno} out of range for {path} ({nlines})")

    # --- grep universe ------------------------------------------------------
    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates", "tests"],
            cwd=root, capture_output=True, text=True,
        )
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    def run_coverage():
        pre = ("(/proc|/sys|fdinfo|mountinfo|meminfo|/task/|/maps|/status|"
               "/stat|/cmdline|/comm|/exe|/cgroup|/mounts|smaps|wchan|"
               "schedstat|mountstats|diskstats|self_maps|self_status|proc_dir|"
               "ProcDir|read_proc_|parse_proc_|proc_path|proc_pid_dir|"
               "maps_path|status_path|stat_path)")
        out = subprocess.run(
            ["grep", "-rn", "-E", pre, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates", "tests"],
            cwd=root, capture_output=True, text=True,
        )
        token_re = re.compile(_COVER_TOKENS)
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            code = strip_line_comment(parts[2])
            if re.search(r"#\[path\s*=", code):
                continue  # `#[path]` source mapping, never a /proc object
            if COVER_IDENT.search(code):
                hits.append((parts[0], int(parts[1]), parts[2]))
                continue
            if not COVER_QUOTED.search(code):
                continue
            # Message literals name /proc in prose ("cannot read /proc/..");
            # real path literals never contain a space. A line counts unless
            # EVERY token-bearing literal on it is prose (a `read` plus an
            # `.expect(".. readable")` still counts via the path literal).
            # A line ending in `\` with an unterminated quote continues a
            # multi-line literal; its visible fragment decides the same way.
            lits = re.findall(r'"[^"\n]*"', code)
            token_lits = [lit for lit in lits if token_re.search(lit)]
            if token_lits and all(" " in lit for lit in token_lits):
                continue
            if not token_lits:
                wo_lits = re.sub(r'"[^"\n]*"', '""', code)
                if '"' in wo_lits and code.rstrip().endswith("\\"):
                    frag = wo_lits.rsplit('"', 1)[1]
                    if " " in frag and token_re.search(frag):
                        continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    models: dict[str, FileModel] = {}

    def model(path):
        if path not in models:
            models[path] = FileModel(root, path)
        return models[path]

    def is_noise(path, lno, text):
        stripped = text.strip()
        if stripped.startswith("//"):
            return True
        try:
            spans = model(path).use_spans
        except OSError:
            spans = []
        if any(s <= lno <= e for s, e in spans):
            return True
        return False

    def attribute(patterns, path, text):
        labels = []
        for entry in patterns:
            label, pat = entry[0], entry[1]
            scope = entry[2] if len(entry) > 2 else None
            if scope is not None and not re.search(scope, path):
                continue
            try:
                if re.search(pat, text):
                    labels.append(label)
            except re.error:
                pass
        return labels

    # --- coverage hits (needed by both the exact-extra rule and layer 4) ---
    cover_hits = run_coverage()
    fuzzy_prod = []
    for path, lno, text in cover_hits:
        if is_noise(path, lno, text):
            continue
        if any(re.search(pat, text) for pat, _ in MESSAGE_EXCLUSIONS):
            continue
        if model(path).is_test_line(lno):
            continue
        fuzzy_prod.append((path, lno, text))
    cover_set = {(p, l) for p, l, _t in fuzzy_prod}

    # --- 3. exact layer -----------------------------------------------------
    exact_hits = run_grep(EXACT_PATTERNS)
    exact_prod = []  # (path, line, labels)
    for path, lno, text in exact_hits:
        labels = attribute(EXACT_PATTERNS, path, text)
        if not labels:
            continue
        # Re-export lines are real dependency edges despite being `use`.
        if is_noise(path, lno, text) and "maps-reexport" not in labels:
            continue
        if model(path).is_test_line(lno):
            continue
        exact_prod.append((path, lno, labels))
    cited_pss = sorted({(p, l) for p, l, d, _ in markers
                        if d in ("PORTED", "SERVED", "SHAPE") and l is not None})
    cited_any = sorted({(p, l) for p, l, d, _ in markers
                        if d != "TEST" and l is not None})
    hit_set = sorted({(p, l) for p, l, _ in exact_prod})
    missing = [h for h in hit_set if h not in set(cited_any)]
    # A PORTED/SERVED/SHAPE marker must ground in a machine hit of either
    # layer: an exact hit, or a coverage hit it anchors (SHAPE/SERVED
    # anchors on raw reads). Ungrounded PSS markers are vacuous claims.
    extra = [c for c in cited_pss if c not in set(hit_set) and c not in cover_set]
    print(f"exact: {len(hit_set)} prod hits, {len(cited_pss)} PORTED/SERVED/SHAPE markers")
    for path, lno in missing:
        labels = sorted({l for p, l2, ls in exact_prod if (p, l2) == (path, lno) for l in ls})
        fail(f"exact MISSING row for {path}:{lno} [{','.join(labels)}]")
    for path, lno in extra:
        fail(f"exact EXTRA marker with no in-tree hit: {path}:{lno}")

    # --- 4. coverage layer --------------------------------------------------
    fuzzy_hits = run_grep(FUZZY_PATTERNS)  # TEST blanket only
    uncovered = []
    fns_with_markers: dict[str, set] = {}
    for p, lno, _d, _r in markers:
        if lno is None:
            continue
        try:
            fn = model(p).enclosing_fn(lno)
        except OSError:
            continue
        fns_with_markers.setdefault(p, set()).add(fn.split(":")[0])
    for path, lno, text in fuzzy_prod:
        fn = model(path).enclosing_fn(lno).split(":")[0]
        if fn not in fns_with_markers.get(path, set()):
            uncovered.append((path, lno, fn, text.strip()[:100]))
    print(f"coverage: {len(cover_hits)} domain lines, {len(uncovered)} uncovered fns' hits")
    for path, lno, fn, text in sorted(uncovered):
        fail(f"coverage UNCOVERED {path}:{lno} in {fn}(): {text}")
    # STAYS/OUT/NOT markers must anchor to a function containing a hit.
    anchored = set()
    for path, lno, _ in exact_prod:
        try:
            anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
        except OSError:
            pass
    for path, lno, _text in fuzzy_prod:
        anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
    for p, lno, d, rowno in markers:
        if d not in ("STAYS", "OUT", "NOT") or lno is None:
            continue
        try:
            fn = model(p).enclosing_fn(lno).split(":")[0]
        except OSError:
            continue  # existence check already reported it
        if (p, fn) not in anchored:
            fail(f"anchor UNGROUNDED {d} marker {p}:{lno} (no hit in {fn}())")

    # --- 5. test blanket ----------------------------------------------------
    test_pats = [p for p, lno, d, _ in markers if d == "TEST" and lno is None]
    for p, lno, d, rowno in markers:
        if d != "TEST" or lno is None:
            continue
        try:
            if not model(p).is_test_line(lno):
                fail(f"CALLERS.md:{rowno}: TEST marker on production line: {p}:{lno}")
        except OSError:
            pass  # existence check already reported it
    test_files: dict[str, int] = {}
    inline_spans = 0
    for path, lno, _text in fuzzy_hits + [(p, l, "") for p, l, _ in exact_hits]:
        if not model(path).is_test_line(lno):
            continue
        test_files[path] = test_files.get(path, 0) + 1
    uncovered_test = []
    for path in sorted(test_files):
        if any(fnmatch.fnmatch(path, pat) for pat in test_pats):
            continue
        # inline spans in prod-path files are blanket-exempt (reported)
        if not TEST_PATH.search(path):
            inline_spans += test_files[path]
            continue
        uncovered_test.append(path)
    print(f"test-blanket: {len(test_files)} files with test hits, "
          f"{len(uncovered_test)} uncovered, {inline_spans} inline-span hits exempt")
    for path in uncovered_test:
        fail(f"test-blanket UNCOVERED file: {path}")

    # --- verdict ------------------------------------------------------------
    if failures:
        print(f"\nFAIL: {len(failures)} problem(s)")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nOK: inventory closed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
