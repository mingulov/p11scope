# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-hostenv (fix round 1).

Verifies that the caller inventory lists every in-tree production site
doing the hostenv job (fd limits/counts/reserves, handle-exhaustion
classification, capability bits, user namespace, security label, glibc
allocator tuning) and cites only real sites:

1. HYGIENE (only with --lane-base): no worktree changes outside
   `crates/shared/scopekit-hostenv/` (CALLERS.md line numbers are
   base-relative; the lane forbids touching product source, so the
   worktree must match base there), and the committed whole-tree
   delta outside the lane is exactly the approved workspace member
   line plus its lockfile package block (validated by content, not
   by name). Default mode runs the content checks (2-5) against the
   current tree, so integrated trees (whose committed sources
   legitimately differ from the lane base) stay checkable.
2. MARKERS EXIST: every `` `path:line` `` marker in CALLERS.md §§1-11
   resolves (path exists, line in range), and the cited line carries
   content: it is not blank or a plain comment (doc comments may
   anchor a definition). A labelled pair row (site cell is exactly
   alternating `` `path:line` `` / plain-identifier spans) also pins
   each cited line to its named identifier. Catches wrong paths and
   stale anchors shifted onto blanks, comments, or neighbours.
3. EXACT (strict both ways, stable sort): for every hostenv symbol or
   domain literal in EXACT_PATTERNS, the production grep hits must be
   cited by a non-TEST row. Missing hits are uninventoried sites.
   PORTED/SERVED/SHAPE markers must ground in a machine hit of either
   layer; ungrounded ones are vacuous claims.
4. COVERAGE: every production hit of the domain battery must share its
   enclosing function with at least one marker (any non-TEST
   disposition). Catches sites no exact pattern names. STAYS markers
   must anchor to a function containing a hit. OUT markers are exempt:
   they point at another lane's owner (procfs text parsers), whose own
   checker anchors them.
5. TEST BLANKET: every file with test-classified battery hits must match
   a TEST-row file pattern, unless all its test hits sit in inline test
   spans (reported for eyeball).

Disposition tokens are the row's last cell, first word: PORTED, SERVED,
SHAPE, STAYS, OUT, TEST, NOT. Rows the parser cannot classify fail loudly.

Universe: `src/` + `crates/` (the lane brief scope), minus
`crates/shared/` (beside-built crates reuse the same symbol names).
`tests/` is out of scope by brief; the three test files touching
hostenv vocabulary (guards + fixtures, no mechanism) are noted in
CALLERS.md §11, not rowed.

Usage: check-callers.py [--lane-base] [REPO_ROOT]   (default root: git toplevel)
--lane-base also runs the lane hygiene checks (worktree-dirt and
committed-delta against the Base: revision); without it only the
content checks run. Exit 0 iff every check passes. Deterministic
output (stable sorts).
"""
import fnmatch
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-hostenv"
CALLERS = f"{LANE_DIR}/CALLERS.md"

# Sections parsed as inventory (§§1-11; method/shapes/API ignored).
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}

# ---------------------------------------------------------------------------
# Exact layer: hostenv symbols + hostenv-exclusive domain literals.
# Each entry: (label, regex[, scope-path-regex]). A hit is `path:line` of a
# matching production line (comments, `use` lines and test spans excluded).
# Plain groups only: valid in both ERE (grep) and Python re.
# Deliberately NOT matched (documented, each with its catcher):
# - generic directory verbs (read_dir/getdents/openat): shared with
#   other lanes' readers; hostenv's census sites co-occur with the
#   bare-fd-path literal, `libc::dirfd`, or fn-name hits. (opendir,
#   readdir and closedir ARE matched: production uses are the discover
#   snapshot and the workload census only.)
# - message-text contents (strerror tables, remedy prose): covered by
#   their matcher's row; the decision points (comparisons, matchers,
#   classifiers) are all matched.
# - `.opened`/`.label()`/`.as_bool()`/`.is_nested_proven()` bare methods:
#   shared method names; defs are file-scoped, uses co-occur with path
#   hits (`userns::`) or sit in cited fns.
# - bare `CAP_BPF` etc. (no _BIT): message vocabulary only; mechanism
#   uses are all `_BIT`-suffixed (exact) except watchdog/doctor consts
#   (file-scoped).
# - `parse_cap_eff` / `parse_user_ns_link`: owned by scopekit-procfs now
#   (plan §2.8 rule 2); their checker exact-matches them. Hostenv rows
#   cite those sites as OUT (anchor-exempt).
# ---------------------------------------------------------------------------
EXACT_PATTERNS = [
    # fd module symbols (src/fd_budget.rs)
    ("fd-handle-exhausted", r"\blibrary_handle_budget_exhausted\b"),
    ("fd-handle-defers", r"\blibrary_handle_budget_defers_next_new\b"),
    ("fd-is-exhaustion-errno", r"\bis_handle_exhaustion_errno\b"),
    ("fd-soft-target", r"\bnofile_soft_target\b"),
    ("fd-raise-outcome", r"\bRaiseNofileOutcome\b"),
    ("fd-raise-with", r"\braise_nofile_soft_with\b"),
    ("fd-raise-hard", r"\braise_nofile_soft_to_hard\b"),
    ("fd-raise", r"\braise_nofile\b"),
    ("fd-breach", r"\bfd_reserve_breached\b"),
    ("fd-count", r"\bopen_fd_count_in\b"),
    ("fd-tick", r"\bFdReserveTick\b"),
    ("fd-tick-from", r"\bfrom_counts\b"),
    ("fd-tick-breached", r"\bbreached\b"),
    ("fd-tick-note", r"\bnote_opened\b"),
    ("fd-tick-note-n", r"\bnote_opened_n\b"),
    ("fd-tick-park", r"\bnote_mount_table_park\b"),
    ("fd-tick-sample-in", r"\bsample_in\b"),
    ("fd-tick-sample-def", r"fn\s+sample\b", r"src/fd_budget\.rs$"),
    ("fd-defers", r"\breserve_defers\b"),
    ("fd-defers-next", r"\breserve_defers_next_open\b"),
    ("fd-claim", r"\bclaim_unreadable_report\b"),
    ("fd-noted", r"\bnote_unreadable_reported\b"),
    ("fd-noted-flag", r"\bUNREADABLE_REPORTED\b"),
    ("fd-reserve-const", r"\bFD_RESERVE\b"),
    ("fd-max-handles", r"\bMAX_CONCURRENT_LIBRARY_HANDLES\b"),
    ("fd-budget-subject", r"\bLIBRARY_HANDLE_BUDGET_SUBJECT\b"),
    ("fd-budget-reason", r"\bLIBRARY_HANDLE_BUDGET_REASON_[A-Z_]+\b"),
    ("fd-unreadable-subject", r"\bUNREADABLE_SUBJECT\b"),
    ("fd-unreadable-reason", r"\bUNREADABLE_REASON\b"),
    ("fd-startup-line", r"\bnofile_startup_line\b"),
    ("fd-opened-test", r"\bopened_for_test\b"),
    ("fd-reserve-tick-var", r"\breserve_tick\b"),
    # handle-exhaustion classifier + attach/bank/capture/sweep policy
    ("fd-is-exhaustion", r"\bis_fd_exhaustion\b"),
    ("fd-is-exhaustion-multi", r"\bis_exhaustion_err\b"),
    ("fd-exhausted-flag", r"\bfd_exhausted\b"),
    ("fd-tick-exhausted-flag", r"\btick_fd_exhausted\b"),
    ("fd-emfile", r"\bEMFILE\b"),
    ("fd-enfile", r"\bENFILE\b"),
    ("fd-chain-errno", r"\battach_chain_errno\b"),
    ("fd-enfile-flag", r"\bexhausted_enfile\b"),
    ("fd-remedy", r"\bexhaustion_remedy\b"),
    ("fd-unfinished", r"\bunfinished_after_exhaustion\b"),
    ("fd-check-headroom", r"\bcheck_fd_headroom_with\b"),
    ("fd-read-snapshot", r"\bread_fd_snapshot\b"),
    ("fd-snapshot-type", r"\bFdSnapshot\b"),
    ("fd-limit-type", r"\bFdLimit\b"),
    ("fd-admit-child", r"\badmit_detail_child_fds\b"),
    ("fd-fds-in-use", r"\bfds_in_use\b"),
    ("fd-preflight", r"\bfd_preflight\b"),
    ("fd-resource", r"\bFD_RESOURCE\b"),
    ("fd-cap-limited", r"\bCaptureCapacityLimited\b"),
    ("fd-census-allowance", r"\bcensus_allowance\b"),
    ("fd-segment-policy", r"\bSegmentPolicy\b"),
    ("fd-try-snapshot", r"fn\s+try_snapshot\b", r"sweep_attribution\.rs$"),
    ("fd-snapshot-def", r"fn\s+snapshot\b", r"sweep_attribution\.rs$"),
    ("fd-from-headroom", r"\bfrom_headroom\b"),
    ("fd-fallback-proving", r"\bfallback_proving\b"),
    ("fd-reserved", r"\breserved\b", r"sweep_attribution\.rs$"),
    ("fd-stat-batch", r"\bstat_batch\b"),
    ("fd-range-stat", r"\bRangeStat\b"),
    ("fd-stat-result", r"\bStatResult\b"),
    ("fd-max-proof-threads", r"\bMAX_PROOF_STAT_THREADS\b"),
    ("fd-lease", r"\bFdLease\b"),
    ("fd-lease-class", r"\bLeaseClass\b"),
    ("fd-reservation", r"\bReservationOwner\b"),
    ("fd-reservation-state", r"\bReservationState\b"),
    ("fd-reserved-pin", r"\bReservedPin\b"),
    # Lease API calls. Global where the name is unambiguous across the
    # tree (verified); file-scoped where the bare verb is shared with
    # other domains (child/custody pins, registry reconciliation), with
    # the scope set to the audited lease-plumbing files.
    ("fd-new", r"\bReservationOwner::new\("),
    ("fd-for-examined", r"\bfor_examined\("),
    ("fd-examined-call", r"\.examined\("),
    ("fd-capacity-call", r"\.examined_capacity\("),
    ("fd-same-owner-call", r"\.same_owner\("),
    ("fd-pin-call", r"\.pin\(",
     r"(sweep_attribution|confirm_shards|kernel_identity|retained_member|caller_registry|overlay_witness|identity|inspect_system)\.rs$"),
    ("fd-transient-call", r"\.transient\(",
     r"(sweep_attribution|confirm_shards|kernel_identity|retained_member|caller_registry|overlay_witness|identity|inspect_system)\.rs$"),
    ("fd-batch-call", r"\.batch\(",
     r"(sweep_attribution|confirm_shards|kernel_identity|retained_member|caller_registry|overlay_witness|identity|inspect_system)\.rs$"),
    ("fd-immediate-call", r"\.immediate\(",
     r"(sweep_attribution|confirm_shards|kernel_identity|retained_member|caller_registry|overlay_witness|identity|inspect_system)\.rs$"),
    ("fd-reconcile-call", r"\.owner\.reconcile\(|custody\.reconcile\("),
    # Refusal strings callers match or embed (typed at switch-over).
    ("fd-resource-reason", r"\bFD_RESOURCE_REASON\b"),
    ("fd-boundary-message", r"quiescent collection boundary"),
    ("fd-io-resources", r"\bIoResources\b"),
    ("fd-proof-pools", r"\bProofPools\b"),
    ("fd-proof-pool", r"\bProofStatPool\b"),
    ("fd-lease-for", r"\bfor_lease\b"),
    ("fd-census-reason", r"\bFD_CENSUS_REASON\b"),
    ("fd-census-entries", r"\bFD_CENSUS_ENTRIES\b"),
    ("fd-immediate", r"\bIMMEDIATE_FDS\b"),
    ("fd-lease-methods", r"fn\s+(examined|examined_capacity|reconcile|batch|immediate|pin|transient|same_owner|reserve|for_examined)\b",
     r"sweep_attribution\.rs$"),
    ("fd-lease-ident", r"\blease\b", r"sweep_attribution\.rs$"),
    ("fd-t7-preflight", r"\bt7_boundary_preflight\b"),
    ("fd-t7-exhaustion", r"\bt7_is_envelope_exhaustion\b"),
    ("fd-t7-reserve", r"\bT7_ENVELOPE_RESERVE_FDS\b"),
    ("fd-observer-markers", r"\bOBSERVER_RESOURCE_MARKERS\b"),
    ("fd-reserved-test", r"\bRESERVED_FDS\b"),
    # rlimit syscalls + constants
    ("rlimit-nofile", r"\bRLIMIT_NOFILE\b"),
    ("rlimit-get", r"\bgetrlimit\b"),
    ("rlimit-set", r"\bsetrlimit\b"),
    ("rlimit-prlimit", r"prlimit64"),
    ("rlimit-infty", r"\bRLIM_INFINITY\b"),
    # own-table close machinery (run child, discover helper, spawn hook)
    ("close-enum", r"\bopen_own_fd_enumeration\b"),
    ("close-range-fn", r"\bclose_enumerated_range\b"),
    ("close-sweep", r"\bclose_sweep_range\b"),
    ("close-harden", r"\bharden_owned_child\b"),
    ("close-collect", r"\bcollect_proc_fd_snapshot\b"),
    ("close-inherited", r"\bclose_inherited_descriptors\b"),
    ("close-inherited-with", r"\bclose_inherited_descriptors_with\b"),
    ("close-fd", r"\bclose_fd\b"),
    ("close-range-syscall", r"\bclose_range_syscall\b"),
    ("close-harden-spawn", r"\bharden_spawn\b"),
    ("close-sys", r"\bSYS_close_range\b"),
    ("close-cloexec-flag", r"\bCLOSE_RANGE_CLOEXEC\b"),
    ("close-dirfd", r"\blibc::dirfd\b"),
    ("close-opendir", r"\bopendir\b"),
    ("close-readdir", r"\breaddir\b"),
    ("close-closedir", r"\bclosedir\b"),
    # caps module: bits, reads, drop
    ("cap-bit", r"\bCAP_([A-Z]+_)+BIT\b"),
    ("cap-bits-table", r"\bCAP_BITS\b"),
    ("cap-kill-wd", r"\bCAP_KILL\b", r"watchdog\.rs$"),
    ("cap-ptrace-wd", r"\bCAP_SYS_PTRACE\b", r"(watchdog|doctor)\.rs$"),
    ("cap-admin-doc", r"\bCAP_SYS_ADMIN\b", r"doctor\.rs$"),
    ("cap-sets", r"\bCapSets\b"),
    ("cap-read-capget", r"\bread_sets_via_capget\b"),
    ("cap-read-eff", r"\bread_effective\b"),
    ("cap-drop", r"\bdrop_to_keep\b"),
    ("cap-header", r"\bCapHeader\b"),
    ("cap-data", r"\bCapData\b"),
    ("cap-sys-get", r"\bSYS_capget\b"),
    ("cap-sys-set", r"\bSYS_capset\b"),
    ("cap-ambient", r"\bPR_CAP_AMBIENT\b"),
    ("cap-ambient-clear", r"\bPR_CAP_AMBIENT_CLEAR_ALL\b"),
    # caps profiles + refusal text (all STAYS)
    ("cap-minimal", r"\bMINIMAL_LIVE\b"),
    ("cap-minimal-mask", r"\bminimal_live_mask\b"),
    ("cap-missing-live", r"\bmissing_for_live\b"),
    ("cap-missing-in", r"\bmissing_in\b"),
    ("cap-needs", r"\bneeds_line\b"),
    ("cap-setcap", r"\bsetcap_command\b"),
    ("cap-setcap-spec", r"\bsetcap_spec\b"),
    ("cap-quote", r"\bquote_binary\b"),
    ("cap-lacking-line", r"\blacking_line\b"),
    ("cap-lacking-note", r"\blacking_note\b"),
    ("cap-current-bin", r"\bcurrent_binary\b"),
    ("cap-note-lacking", r"\bnote_lacking\b"),
    ("cap-load-bits", r"\bLOAD_BITS\b"),
    ("cap-target-bits", r"\bTARGET_READ_BITS\b"),
    ("cap-map-bits", r"\bMAP_FILES_BITS\b"),
    ("cap-post-keep", r"\bpost_setup_keep\b"),
    ("cap-post-needed", r"\bpost_setup_shed_needed\b"),
    ("cap-keep-cmd", r"\bkeep_mask_for_command\b"),
    ("cap-keep-cmd-in", r"\bkeep_mask_for_command_in\b"),
    ("cap-fallback-bits", r"\bsys_admin_fallback_bits\b"),
    ("cap-drop-cmd", r"\bdrop_unneeded_for_command\b"),
    ("cap-invoking", r"\binvoking_effective\b"),
    ("cap-set-invoking", r"\bset_invoking_effective\b"),
    ("cap-clear-invoking", r"\bclear_invoking_effective_for_test\b"),
    ("cap-snapshot-guard", r"\bsnapshot_test_guard\b"),
    ("cap-invoking-static", r"\bINVOKING_EFFECTIVE\b|\bINVOKING_SET\b"),
    ("cap-noted", r"\bNOTED\b", r"src/caps\.rs$"),
    ("cap-read-doctor", r"\bread_cap_eff\b"),
    ("cap-decode", r"\bdecode_caps\b"),
    ("cap-wd-keep", r"\bwatchdog_keep_set\b"),
    ("cap-active", r"\bactive_caps\b"),
    ("cap-clear", r"\bclear_capabilities\b"),
    # userns module (parse owned by scopekit-procfs; rest hostenv)
    ("userns-path", r"\buserns::"),
    ("userns-inode", r"\bINIT_USER_NS_INODE\b"),
    ("userns-enum", r"\bObserverUserNs\b"),
    ("userns-classify-def", r"fn\s+classify\b", r"src/userns\.rs$"),
    ("userns-observer-def", r"fn\s+observer\b", r"src/userns\.rs$"),
    ("userns-init", r"\bin_init_user_ns\b"),
    ("userns-read-own", r"\bread_own_userns_link\b"),
    ("userns-cause-code", r"\bCAUSE_CODE\b"),
    ("userns-cause-line", r"\bCAUSE_LINE\b"),
    ("userns-next", r"\bNEXT_STEP\b"),
    ("userns-label-def", r"fn\s+label\b", r"src/userns\.rs$"),
    ("userns-asbool-def", r"fn\s+as_bool\b", r"src/userns\.rs$"),
    ("userns-nested-def", r"fn\s+is_nested_proven\b", r"src/userns\.rs$"),
    # label module (src/process_access.rs)
    ("label-path", r"\bprocess_access::"),
    ("label-parse", r"\bparse_label\b"),
    ("label-unconfined", r"\bis_unconfined\b"),
    ("label-own", r"\bown_label\b"),
    ("label-sample-type", r"\bAccessSample\b"),
    ("label-block-type", r"\bAccessBlock\b"),
    ("label-fns-def", r"fn\s+(sample|assess|detect|check_row|probe_check|warn_once|stderr_line|gap_reason|ptrace_held|live_has_maps|live_open_mem)\b",
     r"src/process_access\.rs$"),
    ("label-check-name", r"\bCHECK_NAME\b"),
    ("label-sample-n", r"\bSAMPLE_ATTEMPTS\b"),
    ("label-cand-n", r"\bSAMPLE_CANDIDATES\b"),
    ("label-min", r"\bMIN_ATTEMPTED\b"),
    ("label-fix", r"\bFIX\b"),
    # allocator module + pass trim
    ("alloc-path", r"\ballocator::"),
    ("alloc-cap", r"\bMALLOC_ARENA_CAP\b"),
    ("alloc-env", r"\bMALLOC_ARENA_ENV\b"),
    ("alloc-max", r"\bMALLOC_ARENA_MAX\b"),
    ("alloc-test-var", r"\bMALLOC_ARENA_TEST\b"),
    ("alloc-tuning", r"\bAllocatorTuning\b"),
    ("alloc-decide", r"\bdecide_arena_cap\b"),
    ("alloc-apply", r"\bapply_allocator_tuning\b"),
    ("alloc-apply-env", r"\bapply_allocator_tuning_for_env\b"),
    ("alloc-set", r"\bset_arena_max\b"),
    ("alloc-supported", r"\barenas_supported\b"),
    ("alloc-map", r"\bmap_set_result\b"),
    ("alloc-mallopt", r"\bmallopt\b"),
    ("alloc-m-arena", r"\bM_ARENA_MAX\b"),
    ("alloc-trim", r"\bmalloc_trim\b"),
    ("alloc-trim-thresh", r"\bM_TRIM_THRESHOLD\b"),
    ("alloc-reclaim", r"\breclaim_pass_heap\b"),
    ("alloc-trim-pass", r"\btrim_pass_heap\b"),
    # module paths catch cross-module uses redundantly with symbols
    ("fd-path", r"\bfd_budget::"),
    ("caps-path", r"\bcaps::"),
    # domain literals pinned per line (census path, cap lines, ns, attr)
    ("fd-self-fd", r"/proc/self/fd([^0-9a-zA-Z_/]|$)"),
    ("cap-eff-line", r"CapEff:"),
    ("cap-prm-line", r"CapPrm:"),
    ("cap-inh-line", r"CapInh:"),
    ("cap-amb-line", r"CapAmb:"),
    ("userns-link", r"/ns/user"),
    ("userns-shape", r"user:\["),
    ("label-attr", r"/proc/self/attr/"),
]

# ---------------------------------------------------------------------------
# Coverage layer: rlimit adjunct lines. The struct-field lines (`rlim_cur`,
# `rlim_max`) of a limit read/write share their function with the cited
# syscall line; matching them per line would multiply markers without
# adding closure (a struct without its syscall is dead code).
# ---------------------------------------------------------------------------
COVER_PATTERNS = [
    ("rlimit-cur", r"\brlim_cur\b"),
    ("rlimit-max", r"\brlim_max\b"),
]

TEST_PATH = re.compile(r"test|/tests/|^tests/|d4_.*_cells\.rs$|test_subject\.rs$")


# --- FileModel + tokenizer --------------------------------------------------
# Adapted from the scopekit-procfs lane's scripts/check-callers.py (same
# repository family): brace tracking with string/comment awareness, depth-0
# item + test-span detection, multi-line `use` spans, and enclosing-fn
# index. Hostenv diverges in three fixed places (each with a control in
# tests/checker_controls.rs): fn spans end before the next depth-0 item
# (a #[cfg(test)] helper no longer swallows following top-level items),
# the test blanket applies the same scope attribution as the production
# side, and hygiene validates the committed manifest delta by content.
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
        # resolve ends: next fn start with depth <= this fn's depth, else EOF region.
        # A span also ends before the next depth-0 item: top-level
        # structs/enums/impls between functions belong to no function.
        # Without the cap, a #[cfg(test)] helper's span swallows the
        # following top-level items and misclassifies their hits as test
        # (sweep_attribution.rs state_for_test hid `struct FdLease`).
        depth0_starts = sorted(i for i, _, _, _ in items)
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
            for i0 in depth0_starts:
                if i0 + 1 > start:
                    end = min(end, i0)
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


# The only committed Cargo.toml change the lane allows: the workspace
# member line gains this crate, nothing else.
MEMBER_INSERT = ', "crates/shared/scopekit-hostenv"'

# The only committed Cargo.lock additions the lane allows: the new
# package block (stripped lines). Any removed line fails.
LOCK_ADDED = {
    "[[package]]",
    'name = "scopekit-hostenv"',
    'version = "0.0.0"',
    "dependencies = [",
    '"libc",',
    '"p11scope",',
    "]",
    "",
}


def check_manifest_delta(root, base, touched):
    """Validate the committed Cargo.toml/Cargo.lock delta content.

    Returns a failure message, or "" when the delta is exactly the
    approved member line plus its lockfile package block. A product
    edit hiding in the manifest (a dependency, a patch, a feature)
    fails loudly; bump MEMBER_INSERT/LOCK_ADDED if the lane's own
    approved delta legitimately grows.
    """
    for path in sorted(touched):
        diff = subprocess.run(
            ["git", "diff", "-U0", base, "HEAD", "--", path],
            cwd=root, capture_output=True, text=True,
        )
        if diff.returncode != 0:
            return f"git diff {base}..HEAD -- {path} failed; cannot prove manifest delta is approved"
        added = [l[1:] for l in diff.stdout.splitlines()
                 if l.startswith("+") and not l.startswith("+++")]
        removed = [l[1:] for l in diff.stdout.splitlines()
                   if l.startswith("-") and not l.startswith("---")]
        if path == "Cargo.toml":
            if len(removed) != 1 or len(added) != 1:
                return (f"Cargo.toml delta is not the single member line "
                        f"({len(removed)} removed, {len(added)} added)")
            if MEMBER_INSERT not in added[0] or added[0].replace(MEMBER_INSERT, "", 1) != removed[0]:
                return "Cargo.toml delta is not the approved member-line insert"
        elif path == "Cargo.lock":
            if removed:
                return f"Cargo.lock delta removes lines: {removed[:4]}"
            if 'name = "scopekit-hostenv"' not in added:
                return "Cargo.lock delta lacks the scopekit-hostenv package block"
            foreign = sorted({l.strip() for l in added} - LOCK_ADDED)
            if foreign:
                return f"Cargo.lock delta has non-lane lines: {foreign[:4]}"
    return ""


def main():
    args = [arg for arg in sys.argv[1:] if arg != "--lane-base"]
    lane_base = len(args) != len(sys.argv[1:])
    root = args[0] if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    failures = []

    def fail(msg):
        failures.append(msg)

    # --- 0. base SHA + hygiene (lane mode only) ---------------------------
    # Default mode skips this whole section: the content checks below
    # read the current tree, so integrated trees (whose committed
    # sources legitimately differ from the lane base) check clean.
    # --lane-base restores the lane-era base pinning byte for byte.
    callers_path = os.path.join(root, CALLERS)
    try:
        callers_text = open(callers_path).read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    mbase = re.search(r"Base:\s*`([0-9a-f]{7,40})`", callers_text)
    base = mbase.group(1) if mbase else None
    print(f"base: {base or 'UNPARSED'}")
    if not lane_base:
        print("hygiene: skipped (content mode; pass --lane-base for base-pinned checks)")
    else:
        if not base:
            fail("CALLERS.md header does not state Base: `<hex>`")
        # Fail closed when git is unavailable: a tree without .git (or with
        # a broken git) must never report OK on an empty status output.
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True
        )
        if status.returncode != 0:
            fail(f"git status failed ({status.returncode}); cannot prove a clean worktree")
        else:
            outside = [
                line for line in status.stdout.splitlines()
                if line and not line[3:].startswith(LANE_DIR + "/")
            ]
            # No manifest/lock exclusion: the lane's member line is a
            # committed delta (validated by content below), so any worktree
            # dirt outside the lane — manifests included — breaks the gate
            # until committed.
            if outside:
                fail(f"worktree dirt outside {LANE_DIR}/ breaks base-pinning: {outside[:5]}")
            else:
                print("hygiene: worktree matches base outside lane")
        # Committed product sources must still match the base: worktree-dirt
        # alone would miss a committed edit outside the lane (line numbers
        # are base-relative, and the lane contract is new-files-only).
        # Whole tree: the only allowed committed delta outside the lane is
        # the workspace member line plus its lockfile package block.
        if base:
            diff = subprocess.run(
                ["git", "diff", "--name-status", base, "HEAD"],
                cwd=root, capture_output=True, text=True,
            )
            if diff.returncode != 0:
                fail(f"git diff {base}..HEAD failed; cannot prove committed sources match base")
            else:
                touched = []
                for line in diff.stdout.splitlines():
                    parts = line.split("\t")
                    # name-status rows: <status> <path> [<path> for renames].
                    touched.extend(
                        path for path in parts[1:] if path
                        and not path.startswith(LANE_DIR + "/")
                    )
                manifest = {"Cargo.toml", "Cargo.lock"}
                other = sorted(set(touched) - manifest)
                if other:
                    fail(f"committed product sources differ from base: {other[:8]}")
                else:
                    bad_manifest = check_manifest_delta(root, base, set(touched) & manifest)
                    if bad_manifest:
                        fail(bad_manifest)
                    else:
                        print("hygiene: committed sources match base outside lane")

    # --- 1. parse CALLERS.md markers --------------------------------------
    markers = []  # (path, line|None, disposition, rowno)
    labelled = []  # (path, line, ident, rowno) from labelled pair rows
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
        # Labelled pair rows: the site cell is exactly alternating
        # `path:line` / plain-identifier spans with no other text.
        # Each pair pins its cited line to the named identifier
        # (layer 2b below); group rows that list several hits under
        # one trailing symbol name are not pair rows.
        if (
            len(found) >= 2
            and len(found) % 2 == 0
            and not re.sub(r"`[^`]+`", "", cells[0]).strip()
            and all(
                re.match(r"^(?:src|crates|tests)/[^*?\s]+\.rs:\d+$", found[k])
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", found[k + 1])
                for k in range(0, len(found), 2)
            )
        ):
            for k in range(0, len(found), 2):
                pth, lno_s = found[k].rsplit(":", 1)
                labelled.append((pth, int(lno_s), found[k + 1], rowno))
        # Only path-like spans are machine markers; other code spans
        # (symbol names) are prose and ignored.
        pathlike = [m for m in found if re.match(r"^(?:src|crates|tests)/\S+$", m)]
        if not pathlike:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        for mark in pathlike:
            if mark.count(":") >= 1 and mark.rsplit(":", 1)[1].isdigit():
                p, lno = mark.rsplit(":", 1)
                if not re.match(r"^(?:src|crates|tests)/[^*?\s]+\.rs$", p):
                    fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
                    continue
                markers.append((p, int(lno), disp, rowno))
            elif "*" in mark or "?" in mark:
                if disp != "TEST":
                    fail(f"CALLERS.md:{rowno}: glob marker needs TEST disposition")
                    continue
                markers.append((mark, None, disp, rowno))
            elif re.match(r"^(?:src|crates|tests)/\S+$", mark):
                if "," in mark:
                    fail(f"CALLERS.md:{rowno}: expand comma/range lists into one "
                         f"`path:line` marker per site: {mark!r}")
                    continue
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
        if lno is None:
            if not os.path.exists(full):
                fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        if not os.path.isfile(full):
            fail(f"CALLERS.md:{rowno}: cited path does not exist: {path}")
            continue
        with open(full, encoding="utf-8", errors="replace") as fh:
            nlines = sum(1 for _ in fh)
        if lno < 1 or lno > nlines:
            fail(f"CALLERS.md:{rowno}: line {lno} out of range for {path} ({nlines})")

    # --- 2b. line content ---------------------------------------------------
    # A cited line must be a code line: a blank or plain-comment line
    # is not a site (doc comments may anchor the definition they
    # document). Labelled pair rows additionally require the named
    # identifier on the cited line itself, so a stale anchor shifted
    # by an insertion above the item fails here instead of passing
    # on path/range/test-span alone.
    line_cache = {}

    def cited_line(path, lno):
        if path not in line_cache:
            try:
                with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
                    line_cache[path] = fh.read().split("\n")
            except OSError:
                line_cache[path] = []
        lines = line_cache[path]
        return lines[lno - 1] if 1 <= lno <= len(lines) else ""

    for path, lno, _disp, rowno in markers:
        if lno is None or "*" in path or "?" in path:
            continue
        stripped = cited_line(path, lno).strip()
        if not stripped:
            fail(f"CALLERS.md:{rowno}: cited line is blank: {path}:{lno}")
        elif (
            stripped.startswith("//")
            and not stripped.startswith("///")
            and not stripped.startswith("//!")
        ):
            fail(f"CALLERS.md:{rowno}: cited line is a plain comment: {path}:{lno}")
    for path, lno, ident, rowno in labelled:
        if not re.search(rf"\b{re.escape(ident)}\b", cited_line(path, lno)):
            fail(
                f"CALLERS.md:{rowno}: cited line does not contain labelled "
                f"item `{ident}`: {path}:{lno}"
            )
    print(f"labelled pairs: {len(labelled)}")

    # --- grep universe ------------------------------------------------------
    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "--exclude-dir=shared", "src", "crates"],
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

    def production_hits(patterns):
        prod = []  # (path, line, labels)
        for path, lno, text in run_grep(patterns):
            labels = attribute(patterns, path, text)
            if not labels:
                continue
            if is_noise(path, lno, text):
                continue
            if model(path).is_test_line(lno):
                continue
            prod.append((path, lno, labels))
        return prod

    # --- 3. exact layer -----------------------------------------------------
    exact_prod = production_hits(EXACT_PATTERNS)
    cover_prod = production_hits(COVER_PATTERNS)
    hit_set = sorted({(p, l) for p, l, _ in exact_prod})
    cover_set = {(p, l) for p, l, _ in cover_prod}
    cited_pss = sorted({(p, l) for p, l, d, _ in markers
                        if d in ("PORTED", "SERVED", "SHAPE") and l is not None})
    cited_any = sorted({(p, l) for p, l, d, _ in markers
                        if d != "TEST" and l is not None})
    missing = [h for h in hit_set if h not in set(cited_any)]
    # A PORTED/SERVED/SHAPE marker must ground in a machine hit of either
    # layer. Ungrounded PSS markers are vacuous claims.
    extra = [c for c in cited_pss if c not in set(hit_set) and c not in cover_set]
    print(f"exact: {len(hit_set)} prod hits, {len(cited_pss)} PORTED/SERVED/SHAPE markers")
    for path, lno in missing:
        labels = sorted({l for p, l2, ls in exact_prod if (p, l2) == (path, lno) for l in ls})
        fail(f"exact MISSING row for {path}:{lno} [{','.join(labels)}]")
    for path, lno in extra:
        fail(f"exact EXTRA marker with no in-tree hit: {path}:{lno}")

    # --- 4. coverage layer --------------------------------------------------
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
    for path, lno, text in [(p, l, "") for p, l, _ in cover_prod]:
        fn = model(path).enclosing_fn(lno).split(":")[0]
        if fn not in fns_with_markers.get(path, set()):
            uncovered.append((path, lno, fn))
    print(f"coverage: {len(cover_prod)} adjunct lines, {len(uncovered)} uncovered fns' hits")
    for path, lno, fn in sorted(uncovered):
        fail(f"coverage UNCOVERED {path}:{lno} in {fn}()")
    # STAYS/NOT markers must anchor to a function containing a hit.
    # OUT markers are exempt: they point at another lane's owner, whose
    # own checker anchors them.
    anchored = set()
    for path, lno, _ in exact_prod:
        try:
            anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
        except OSError:
            pass
    for path, lno, _ in cover_prod:
        anchored.add((path, model(path).enclosing_fn(lno).split(":")[0]))
    for p, lno, d, rowno in markers:
        if d not in ("STAYS", "NOT") or lno is None:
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
    all_hits = run_grep(EXACT_PATTERNS) + run_grep(COVER_PATTERNS)
    for path, lno, text in all_hits:
        # Same attribution as the production side: a raw ERE hit no
        # in-scope pattern claims (e.g. a non-lease `.pin(` outside the
        # lease-file scope) is not a battery hit at all.
        if not attribute(EXACT_PATTERNS + COVER_PATTERNS, path, text):
            continue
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

