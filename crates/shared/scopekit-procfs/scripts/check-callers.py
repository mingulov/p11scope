# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-procfs (fix round 3: line-exact).

Every in-tree production `/proc` reader/parser line is a machine record;
every record has exactly one inventory row; every row matches a record.
No function-granular anchoring: a second read on a new line in an already
inventoried function is a new record and fails without its own row.

Hit universe = EXACT_PATTERNS matches + COVER-token matches on production
lines (`src/`, `crates/`, `tests/`, minus `crates/shared/`; comments, `use`
lines and test spans excluded). One record per (line, match):
(path, line, enclosing-symbol, kind) with kind `exact:<label>` or
`cover:<token>` / `cover:ident:<name>`.

Row grammar (strict, §§1-8 site rows, exactly 6 cells):
  | `path:line` | `symbol` | `kind` | target | DISP[ reason] | notes |
- site: exactly one backticked `path:line` marker.
- symbol: backticked enclosing symbol (`<top>` or ident); the checker
  recomputes it for the cited line and requires equality.
- kind: backticked record kind; set equality on the full tuple means a
  wrong kind is both a missing record and an extra row.
- target: backticked `mod::Item[::Assoc]` that must exist in this crate
  (PORTED/SERVED/SHAPE), or bare `-` (STAYS/OUT/NOT).
- disposition: first word PORTED/SERVED/SHAPE/STAYS/OUT/NOT;
  STAYS/OUT/NOT require a non-empty reason and target `-`.
- notes: free text (may be empty). Literal `|` must be escaped `\\|`.
TEST blanket rows keep the 3-cell glob shape with TEST disposition;
bare paths must exist. TEST site rows are rejected (test lines are
blanket-covered, never inventoried per hit).

Checks: hygiene, existence, grammar, duplicate tuples, set equality both
ways, crate-target membership, test blanket. Exit 0 iff all pass.
`--emit-records` prints the hit universe as TSV and exits 0.
Deterministic output (stable sorts).
"""
import fnmatch
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-procfs"
CALLERS = f"{LANE_DIR}/CALLERS.md"
CRATE_SRC = f"{LANE_DIR}/src"

# Sections parsed as inventory (§1-§8; method/deltas/findings/API ignored).
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8}

DISPOSITIONS = ("PORTED", "SERVED", "SHAPE", "STAYS", "OUT", "NOT")

# ---------------------------------------------------------------------------
# Exact layer: replaced symbols + ported shapes.
# Each entry: (label, regex[, path-scope]). One record per matching label.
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
    ("MountinfoBound-variant", r"MountinfoBound::(OneShot|Resumable)\b"),
    ("mountinfo-consts-def", r"\bMAX_MOUNTINFO_BYTES\s*[:=]|\bMAX_MOUNTINFO_ENTRIES\s*[:=]|\bMOUNTINFO_STRIDE\s*[:=]|\bMOUNTINFO_BYTE_STRIDE\s*[:=]|\bREAD_CHUNK\s*[:=]|\bMOUNTINFO_CEILING_REASON\s*[:=]|\bMOUNTINFO_ENTRY_CEILING_REASON\s*[:=]"),
    # metered module
    ("MeteredFile-open", r"MeteredFile::(open|directory)\b"),
    ("find_line", r"\bfind_line\b"),
    ("read_record", r"\bread_record\b"),
    ("readlink_once", r"\breadlink_once\b"),
    ("poll_ready_once", r"\bpoll_ready_once\b"),
    ("metered-fstat", r"metered_io::fstat\b|fn\s+fstat\b"),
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
EXACT_LABELS = {e[0] for e in EXACT_PATTERNS}

# ---------------------------------------------------------------------------
# Coverage layer: domain tokens naming /proc-/sys-domain objects.
# (name, literal). Order = tie-break for equal-length matches on one
# literal (entries before roots). Attribution: longest token per
# non-prose literal wins; idents attribute by matched name.
# ---------------------------------------------------------------------------
COVER_TOKENS = [
    ("self-mountinfo", "self/mountinfo"),
    ("mountstats", "mountstats"),
    ("diskstats", "diskstats"),
    ("schedstat", "schedstat"),
    ("mountinfo", "mountinfo"),
    ("self-maps", "self/maps"),
    ("self-status", "self/status"),
    ("self-stat", "self/stat"),
    ("self-task", "self/task"),
    ("meminfo", "meminfo"),
    ("cgroup", "/cgroup"),
    ("cmdline", "/cmdline"),
    ("mounts", "/mounts"),
    ("status", "/status"),
    ("fdinfo", "fdinfo"),
    ("task", "/task/"),
    ("maps", "/maps"),
    ("comm", "/comm"),
    ("stat", "/stat"),
    ("proc", "/proc"),
    ("smaps", "smaps"),
    ("wchan", "wchan"),
    ("sys", "/sys"),
    ("exe", "/exe"),
]
_COVER_TOKENS = "|".join(re.escape(t) for _, t in COVER_TOKENS)
COVER_QUOTED = re.compile(r'"[^"\n]*?(?:' + _COVER_TOKENS + r")")
COVER_IDENT = re.compile(
    r"\b(self_maps|self_status|proc_dir|ProcDir|read_proc_\w+|parse_proc_\w+|"
    r"proc_path|proc_pid_dir|maps_path|status_path|stat_path)\b")

# Fuzzy layer: TEST-blanket scan only (whole-file globs for test files).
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


# Reviewed noise exclusions (pattern, reason).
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


def blank_strings_comments(text):
    """Copy of text with string/char-literal and comment chars blanked
    (newlines kept), so structural regexes never match inside them."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = i
            while j < n and text[j] != "\n":
                j += 1
            blank(i, j)
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            depth_c = 1
            j = i + 2
            while j < n and depth_c:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth_c += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth_c -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            blank(i, min(j + 1, n))
            i = min(j + 1, n)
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
                end = n if k == -1 else k + len(closer)
                blank(i, end)
                i = end
            else:
                i += 1
        elif c == "'" and i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
            j = i + 1
            while j < n and text[j] != "'":
                if text[j] == "\\":
                    j += 1
                j += 1
            blank(i, min(j + 1, n))
            i = min(j + 1, n)
        else:
            i += 1
    return "".join(out)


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
        # Masked twin: strings/comments blanked, so structural matches
        # (fn spans, use spans, depth-0 items) never fire inside them.
        self.masked = blank_strings_comments(self.text)
        self.masked_lines = self.masked.split("\n")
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
        for i, line in enumerate(self.masked_lines):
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
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\b[^;]*;", self.masked
        ):
            start = self.masked.count("\n", 0, m.start()) + 1
            end = self.masked.count("\n", 0, m.end()) + 1
            self.use_spans.append((start, end))
        # enclosing-fn index: fn spans at any depth.
        self.fn_spans = []  # (name, start1, end1)
        for m in re.finditer(r"fn\s+([A-Za-z0-9_]+)\s*(?:<[^;{}]*>)?\s*\(", self.masked):
            lno = self.masked.count("\n", 0, m.start())
            self.fn_spans.append((m.group(1), lno + 1, None))
        # resolve ends: the closing brace caps every span (a top-level item
        # after a method body must not inherit the method's span), falling
        # back to next-fn-start for brace-less declarations.
        ordered = sorted(self.fn_spans, key=lambda s: s[1])
        braces = [(ln, b) for b, ln in toks]
        resolved = []
        for idx, (name, start, _) in enumerate(ordered):
            start_depth = self.depth_at[start - 1] if start - 1 < len(self.depth_at) else 0
            end = len(self.lines)
            for j in range(idx + 1, len(ordered)):
                _, other_start, _ = ordered[j]
                if self.depth_at[other_start - 1] <= start_depth:
                    end = other_start - 1
                    break
            # brace cap: match the first `{` at/after the fn line.
            opens = [ln for ln, b in braces if b == "{" and ln >= start - 1]
            if opens:
                depth = start_depth
                for ln, b in sorted(braces):
                    if ln < opens[0]:
                        continue
                    depth += 1 if b == "{" else -1
                    if depth <= start_depth:
                        end = min(end, ln + 1)
                        break
            # depth-drop cap: a span never outlives its enclosing block
            # (trait-decl spans end when the trait closes).
            for k in range(start, len(self.depth_at)):
                if self.depth_at[k] < start_depth:
                    end = min(end, k)
                    break
            resolved.append((name, start, end))
        self.fn_spans = resolved
        # `#[cfg(test)]` statements nested inside functions (depth-0 items
        # are handled above): the attributed statement is test code. A
        # nested `fn` attributes its whole span; anything else attributes
        # the next non-blank line only.
        for i, line in enumerate(self.masked_lines):
            if not line.strip().startswith("#[cfg(test)]"):
                continue
            self.test_spans.append((i + 1, i + 1))
            if self.depth_at[i] == 0:
                continue
            j = i + 1
            while j < len(self.masked_lines) and not self.masked_lines[j].strip():
                j += 1
            if j >= len(self.masked_lines):
                continue
            mfn = re.match(r"(pub(\([^)]*\))?\s+)?fn\s+([A-Za-z0-9_]+)", self.masked_lines[j].strip())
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

    def enclosing_symbol(self, lno):
        return self.enclosing_fn(lno).split(":")[0]


def crate_inventory(root):
    """Public API of this crate as `mod::Item` / `mod::Type::Assoc` paths.

    Line-based over masked text with brace-depth tracking: top-level
    `pub` items, inherent-`impl` assoc fns/consts, enum variants, and
    pub struct fields. `#[cfg(test)]` items are excluded.
    """
    items = set()
    lib = os.path.join(root, CRATE_SRC, "lib.rs")
    try:
        lib_text = open(lib, encoding="utf-8", errors="replace").read()
    except OSError:
        return items
    mods = re.findall(r"(?m)^pub\s+mod\s+([A-Za-z0-9_]+)\s*;", lib_text)
    for mod in mods:
        path = os.path.join(root, CRATE_SRC, f"{mod}.rs")
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        masked = blank_strings_comments(text)
        lines = masked.split("\n")
        toks = list(tokenize(text))
        depth_at = [0] * (len(lines) + 1)
        d, ti = 0, 0
        for ln in range(len(lines)):
            while ti < len(toks) and toks[ti][1] < ln:
                d += 1 if toks[ti][0] == "{" else -1
                ti += 1
            depth_at[ln] = max(d, 0)
        # cfg(test) gating: attribute line marks the next item line, and
        # a gated `mod` poisons its whole span (test-only helpers with
        # `pub` items, e.g. `syscall_test`, must not be valid targets).
        gated = set()
        for i, line in enumerate(lines):
            if not line.strip().startswith("#[cfg(test)]"):
                continue
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            gated.add(j)
            if re.match(r"(pub\s+)?mod\s+[A-Za-z0-9_]*", lines[j].strip()):
                if "{" not in lines[j]:
                    continue  # `mod foo;` file decl: no inline span
                open_ln = j
                inner = depth_at[open_ln] + 1
                for k in range(j, len(lines)):
                    if k > open_ln and depth_at[k] < inner:
                        break
                    gated.add(k)
        # inherent impl spans: (type, start0, end0); trait impls skipped.
        impls = []
        for m in re.finditer(r"(?m)^impl\s*(?:<[^>]*>\s*)?([A-Za-z_][A-Za-z0-9_]*)", masked):
            lno = masked.count("\n", 0, m.start())
            if " for " in lines[lno].split("{")[0]:
                continue  # trait impl: no pub assoc items
            brace = masked.find("{", m.start())
            if brace == -1:
                continue
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            impls.append((m.group(1), open_ln, end))
        # enum spans for variants: (name, body_start0, end0).
        enums = []
        for m in re.finditer(r"(?m)^pub\s+enum\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
            lno = masked.count("\n", 0, m.start())
            brace = masked.find("{", m.start())
            if brace == -1:
                continue
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            enums.append((m.group(1), open_ln, end, base))
        for i, line in enumerate(lines):
            if i in gated:
                continue
            stripped = line.strip()
            m = re.match(
                r"pub\s+(?:unsafe\s+)?(fn|struct|enum|const|static|trait|type)\s+"
                r"([A-Za-z_][A-Za-z0-9_]*)", stripped)
            if not m:
                continue
            name = m.group(2)
            if depth_at[i] != 0:
                continue  # nested (test mods, fn bodies): not public API
            items.add(f"{mod}::{name}")
        for typ, start, end in impls:
            for i in range(start + 1, end + 1):
                if i in gated:
                    continue
                m = re.match(
                    r"pub\s+(?:unsafe\s+)?(fn|const|static|type)\s+"
                    r"([A-Za-z_][A-Za-z0-9_]*)", lines[i].strip())
                if m:
                    items.add(f"{mod}::{typ}::{m.group(2)}")
        # pub struct fields: `mod::Struct::field` (braced structs only).
        for m in re.finditer(r"(?m)^pub\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
            brace = masked.find("{", m.start())
            semi = masked.find(";", m.start())
            if brace == -1 or (semi != -1 and semi < brace):
                continue  # tuple/unit struct: no named fields
            open_ln = masked.count("\n", 0, brace)
            base = depth_at[open_ln + 1] if open_ln + 1 < len(depth_at) else 1
            end = len(lines) - 1
            for k in range(open_ln + 1, len(lines)):
                if depth_at[k] < base:
                    end = k - 1
                    break
            for i in range(open_ln + 1, end + 1):
                if depth_at[i] != base or i in gated:
                    continue
                f = re.match(r"pub\s+([a-z_][A-Za-z0-9_]*)\s*:", lines[i].strip())
                if f:
                    items.add(f"{mod}::{m.group(1)}::{f.group(1)}")
        for enum, _start, end, base in enums:
            for i in range(_start + 1, end + 1):
                if depth_at[i] != base or i in gated:
                    continue
                m = re.match(r"([A-Z][A-Za-z0-9_]*)\s*(?:\(|\{|,|=|$)", lines[i].strip())
                if m:
                    items.add(f"{mod}::{enum}::{m.group(1)}")
    return items


def split_cells(line):
    """Split a markdown table row on unescaped pipes."""
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]


def cover_records_for(code):
    """Coverage kinds attributable to one code line (no spaces = path, not
    prose). Returns a set of `cover:<token>` / `cover:ident:<name>`."""
    recs = set()
    for lit in re.findall(r'"[^"\n]*"', code):
        if " " in lit:
            continue  # message prose, not a path
        cands = [(name, tok) for name, tok in COVER_TOKENS if tok in lit]
        if cands:
            best = sorted(cands, key=lambda t: (-len(t[1]), COVER_TOKENS.index(t)))[0]
            recs.add(f"cover:{best[0]}")
    wo_lits = re.sub(r'"[^"\n]*"', '""', code)
    if '"' in wo_lits:
        # Unterminated quote: multi-line literal fragment; prose iff spaced.
        frag = wo_lits.rsplit('"', 1)[1]
        if " " not in frag:
            cands = [(name, tok) for name, tok in COVER_TOKENS if tok in frag]
            if cands:
                best = sorted(cands, key=lambda t: (-len(t[1]), COVER_TOKENS.index(t)))[0]
                recs.add(f"cover:{best[0]}")
    for m in COVER_IDENT.finditer(code):
        recs.add(f"cover:ident:{m.group(1)}")
    return recs


def main():
    emit_only = "--emit-records" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--emit-records"]
    root = args[0] if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []

    def fail(msg):
        failures.append(msg)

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

    def run_cover_grep():
        pre = "(" + "|".join(
            ["(/proc|/sys|fdinfo|mountinfo|meminfo|/task/|/maps|/status|"
             "/stat|/cmdline|/comm|/exe|/cgroup|/mounts|smaps|wchan|"
             "schedstat|mountstats|diskstats|self_maps|self_status|proc_dir|"
             "ProcDir|read_proc_|parse_proc_|proc_path|proc_pid_dir|"
             "maps_path|status_path|stat_path)"]
        ) + ")"
        out = subprocess.run(
            ["grep", "-rn", "-E", pre, "--include=*.rs",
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

    # --- hit universe: one record per (line, match) --------------------------
    # record = (path, line, symbol, kind); kind is exact:<label> or cover:*.
    records = set()
    for path, lno, text in run_grep(EXACT_PATTERNS):
        labels = attribute(EXACT_PATTERNS, path, text)
        if not labels:
            continue
        # Re-export lines are real dependency edges despite being `use`.
        if is_noise(path, lno, text) and "maps-reexport" not in labels:
            continue
        if model(path).is_test_line(lno):
            continue
        sym = model(path).enclosing_symbol(lno)
        for label in labels:
            records.add((path, lno, sym, f"exact:{label}"))
    for path, lno, text in run_cover_grep():
        if is_noise(path, lno, text):
            continue
        if any(re.search(pat, text) for pat, _ in MESSAGE_EXCLUSIONS):
            continue
        if model(path).is_test_line(lno):
            continue
        code = strip_line_comment(text)
        if re.search(r"#\[path\s*=", code):
            continue  # `#[path]` source mapping, never a /proc object
        kinds = cover_records_for(code)
        if not kinds:
            continue
        sym = model(path).enclosing_symbol(lno)
        for kind in kinds:
            records.add((path, lno, sym, kind))

    if emit_only:
        for p, lno, sym, kind in sorted(records):
            print(f"{p}\t{lno}\t{sym}\t{kind}")
        print(f"# {len(records)} records", file=sys.stderr)
        return 0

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

    # --- 1. parse + grammar-check CALLERS.md rows ---------------------------
    # site_rows: (path, line, symbol, kind, target|None, disp, reason, rowno)
    site_rows = []
    test_pats = []
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = split_cells(line)
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        first_spans = re.findall(r"`([^`]+)`", cells[0])
        if not first_spans:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        has_site = any(":" in s and s.rsplit(":", 1)[1].isdigit() for s in first_spans)
        if not has_site:
            # TEST blanket row: 3 cells, globs/bare paths only, TEST disp.
            if len(cells) != 3:
                fail(f"CALLERS.md:{rowno}: blanket row needs exactly 3 cells")
                continue
            disp = cells[-1].split()[0].rstrip(":,;") if cells[-1].split() else ""
            if disp != "TEST":
                fail(f"CALLERS.md:{rowno}: non-site row needs TEST disposition")
                continue
            for mark in first_spans:
                if not re.match(r"^(?:src|crates|tests)/\S+$", mark) and "*" not in mark and "?" not in mark:
                    fail(f"CALLERS.md:{rowno}: bad blanket marker {mark!r}")
                    continue
                test_pats.append(mark)
            continue
        # Site row: strict 6-cell grammar.
        if len(cells) != 6:
            fail(f"CALLERS.md:{rowno}: site row needs exactly 6 cells, has {len(cells)}")
            continue
        site_spans = re.findall(r"`([^`]+)`", cells[0])
        if len(site_spans) != 1 or cells[0].strip() != f"`{site_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: site cell must be exactly one `path:line` marker")
            continue
        mark = site_spans[0]
        if mark.count(":") < 1 or not mark.rsplit(":", 1)[1].isdigit():
            fail(f"CALLERS.md:{rowno}: bad site marker {mark!r}")
            continue
        p, lno = mark.rsplit(":", 1)
        if not re.match(r"^(?:src|crates|tests)/[^*?\s]+$", p):
            fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
            continue
        lno = int(lno)
        sym_spans = re.findall(r"`([^`]+)`", cells[1])
        if len(sym_spans) != 1 or cells[1].strip() != f"`{sym_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: symbol cell must be exactly one `symbol` marker")
            continue
        sym = sym_spans[0]
        if sym != "<top>" and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sym):
            fail(f"CALLERS.md:{rowno}: bad symbol {sym!r}")
            continue
        kind_spans = re.findall(r"`([^`]+)`", cells[2])
        if len(kind_spans) != 1 or cells[2].strip() != f"`{kind_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: kind cell must be exactly one `kind` marker")
            continue
        kind = kind_spans[0]
        if not (re.match(r"^exact:[A-Za-z0-9_:.\-]+$", kind)
                or re.match(r"^cover:[a-z][a-z0-9\-]*$", kind)
                or re.match(r"^cover:ident:[A-Za-z_][A-Za-z0-9_]*$", kind)):
            fail(f"CALLERS.md:{rowno}: bad kind {kind!r}")
            continue
        if kind.startswith("exact:") and kind[6:] not in EXACT_LABELS:
            fail(f"CALLERS.md:{rowno}: unknown exact label {kind[6:]!r}")
            continue
        tcell = cells[3].strip()
        target = None
        if tcell != "-":
            tspans = re.findall(r"`([^`]+)`", tcell)
            if len(tspans) != 1 or tcell != f"`{tspans[0]}`":
                fail(f"CALLERS.md:{rowno}: target cell must be `mod::Item[::Assoc]` or `-`")
                continue
            target = tspans[0]
            if not re.match(r"^[a-z_][a-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*){1,2}$", target):
                fail(f"CALLERS.md:{rowno}: bad target path {target!r}")
                continue
        words = cells[4].split()
        disp = words[0].rstrip(":,;") if words else ""
        if disp == "TEST":
            fail(f"CALLERS.md:{rowno}: TEST site rows rejected; test coverage via blanket globs")
            disp = None
        elif disp not in DISPOSITIONS:
            fail(f"CALLERS.md:{rowno}: unparseable disposition {cells[4][:40]!r}")
            disp = None
        reason = cells[4][len(words[0]):].strip() if words else ""
        # Target/disposition/reason violations fail loudly but still cite
        # the tuple, so the equality check stays precise (no phantom
        # MISSING for a row that exists with a bad classification).
        if disp in ("PORTED", "SERVED", "SHAPE"):
            if target is None:
                fail(f"CALLERS.md:{rowno}: {disp} row needs a crate target, not `-`")
        elif disp is not None:
            if target is not None:
                fail(f"CALLERS.md:{rowno}: {disp} row needs `-` target with a reason")
            if not reason:
                fail(f"CALLERS.md:{rowno}: {disp} row needs a non-empty reason")
        site_rows.append((p, lno, sym, kind, target, disp, reason, rowno))
    print(f"rows: {len(site_rows)} site rows, {len(test_pats)} blanket patterns")

    # --- 2. existence + symbol recomputation --------------------------------
    for p, lno, sym, kind, _t, _d, _r, rowno in site_rows:
        full = os.path.join(root, p)
        if not os.path.isfile(full):
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {p}")
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            nlines = sum(1 for _ in fh)
        if lno < 1 or lno > nlines:
            fail(f"CALLERS.md:{rowno}: line {lno} out of range for {p} ({nlines})")
            continue
        try:
            actual = model(p).enclosing_symbol(lno)
        except OSError:
            continue
        if actual != sym:
            fail(f"CALLERS.md:{rowno}: symbol mismatch at {p}:{lno}: row says `{sym}`, tree has `{actual}`")

    # --- 3. crate-target membership ------------------------------------------
    inventory = crate_inventory(root)
    print(f"crate: {len(inventory)} public items")
    if not inventory:
        fail("crate inventory empty: cannot validate targets")
    for p, lno, _s, _k, target, disp, _r, rowno in site_rows:
        if target is None:
            continue
        mod = target.split("::")[0]
        if not os.path.isfile(os.path.join(root, CRATE_SRC, f"{mod}.rs")):
            fail(f"CALLERS.md:{rowno}: target module {mod!r} is not this crate's ({p}:{lno})")
        elif target not in inventory:
            fail(f"CALLERS.md:{rowno}: bogus target `{target}` ({p}:{lno} {disp})")

    # --- 4. set equality on full tuples --------------------------------------
    cited = {}
    for p, lno, sym, kind, _t, _d, _r, rowno in site_rows:
        key = (p, lno, sym, kind)
        if key in cited:
            fail(f"CALLERS.md:{rowno}: duplicate row for {p}:{lno} `{sym}` `{kind}` "
                 f"(first at :{cited[key]})")
        else:
            cited[key] = rowno
    missing = sorted(set(records) - set(cited))
    extra = sorted(set(cited) - set(records))
    print(f"equality: {len(records)} hit records, {len(cited)} cited tuples")
    for p, lno, sym, kind in missing:
        fail(f"MISSING row for {p}:{lno} `{sym}` `{kind}` "
             f"|| skeleton: | `{p}:{lno}` | `{sym}` | `{kind}` | `TARGET`/`-` | DISP reason | notes |")
    for p, lno, sym, kind in extra:
        fail(f"CALLERS.md:{cited[(p, lno, sym, kind)]}: EXTRA row with no in-tree hit: "
             f"{p}:{lno} `{sym}` `{kind}`")

    # --- 5. test blanket ------------------------------------------------------
    fuzzy_hits = run_grep(FUZZY_PATTERNS)
    exact_hits = run_grep(EXACT_PATTERNS)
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
