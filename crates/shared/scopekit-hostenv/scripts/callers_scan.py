# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Shared hostenv battery scanner for the CALLERS.md inventory.

Single source of the exact/coverage patterns, the file model (test
spans, use spans, enclosing functions) and the hit scan used by both
`check-callers.py` (the gate) and `generate-callers.py` (the
regeneration script), so the two can never disagree about what a
hit is. Pattern comments below record the accepted scanner
boundary: sites outside it carry no row by design.
"""
import difflib
import os
import re
import subprocess

# ---------------------------------------------------------------------------
# Exact layer: hostenv symbols + hostenv-exclusive domain literals.
# Each entry: (label, regex[, scope-path-regex]). A hit is `path:line` of a
# matching production line (comments, `use` lines and test spans excluded).
# Plain groups only: valid in both ERE (grep) and Python re.
# Deliberately NOT matched (accepted boundary of the shared scanner
# definition; no catching layer - such sites are not rowed):
# - generic directory verbs (read_dir/getdents/openat): shared with
#   other lanes' readers; hostenv's census sites co-occur with the
#   bare-fd-path literal, `libc::dirfd`, or fn-name hits. (opendir,
#   readdir and closedir ARE matched: production uses are the discover
#   snapshot and the workload census only.)
# - syntax-token patterns are attributed on the code-only line
#   (string/comment contents blanked, format captures kept), so a
#   token that appears only as message text (`.expect("readdir")`)
#   rows nothing. The LITERAL_LABELS below are the deliberate
#   exception: their match target is text content (paths handed to
#   a reader, `CapEff:` lines, env-var names, errno vocabulary in
#   refusal strings and `contains(..)` classifiers), so they are
#   attributed on the raw line.
# - `.opened`/`.label()`/`.as_bool()`/`.is_nested_proven()` bare methods:
#   shared method names; defs are file-scoped, bare uses are outside
#   the boundary unless they co-occur with a path hit (`userns::`).
# - bare `CAP_BPF` etc. (no _BIT): message vocabulary only; mechanism
#   uses are all `_BIT`-suffixed (exact) except watchdog/doctor consts
#   (file-scoped).
# - `parse_cap_eff` / `parse_user_ns_link`: owned by scopekit-procfs now
#   (plan §2.8 rule 2); their owning checker exact-matches them.
#   Hostenv rows cite those sites as OUT prose (anchor-exempt).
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

# Literal-class labels: attributed on the raw line because their
# match target is text content by design (see the pattern header).
# Everything else is a syntax token, attributed on the code-only
# line (strings/comments blanked). The split is explicit here so a
# string-only message mention can never masquerade as a call site
# for a syntax label, and a deliberate literal site (the
# `/proc/self/fd` path passed to `read_dir`) keeps its row.
LITERAL_LABELS = frozenset({
    # Domain literals read or matched as data.
    "fd-self-fd", "cap-eff-line", "cap-prm-line", "cap-inh-line",
    "cap-amb-line", "userns-link", "userns-shape", "label-attr",
    # Refusal-message text and the classifiers matching it.
    "fd-boundary-message", "fd-emfile", "fd-enfile", "rlimit-nofile",
    # Doctor/watchdog diagnosis-message vocabulary (scoped patterns).
    "cap-admin-doc", "cap-ptrace-wd", "cap-kill-wd",
    # Environment-variable names handled as text.
    "alloc-max", "alloc-test-var",
})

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
_FORMAT_CAPTURE_RE = re.compile(r"\{(?:[A-Za-z0-9_]+)?(?::[^{}]{0,80})?\}")


def blank_non_code(text):
    """Blank comments and string/char literals, keeping offsets/newlines.

    Format-string captures (`{IDENT}`, `{0}`, `{IDENT:spec}`) are
    kept verbatim: they are real code references embedded in a
    string, so a syntax token there is a code use, not message
    text. Everything else inside a literal is blanked.
    """
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def blank_string(a, b):
        i = a
        while i < b:
            c = text[i]
            if c == "{":
                if i + 1 < b and text[i + 1] == "{":
                    blank(i, i + 2)
                    i += 2
                    continue
                m = _FORMAT_CAPTURE_RE.match(text, i, b)
                if m:
                    i = m.end()
                    continue
                blank(i, i + 1)
                i += 1
                continue
            if c == "}":
                blank(i, i + 2 if i + 1 < b and text[i + 1] == "}" else i + 1)
                i += 2 if i + 1 < b and text[i + 1] == "}" else 1
                continue
            if c != "\n":
                out[i] = " "
            i += 1

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            blank(i, n if j < 0 else j)
            i = n if j < 0 else j
        elif c == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == "r" and nxt in "#\"":
            m = re.match(r'r#*"', text[i:])
            if m:
                close = '"' + "#" * (len(m.group(0)) - 2)
                j = text.find(close, i + len(m.group(0)))
                j = n if j < 0 else j + len(close)
                blank_string(i, j)
                i = j
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            blank_string(i, j)
            i = j
        elif c == "'":
            m = re.match(r"'(?:\\.|[^'\\])'", text[i:])
            if m:
                blank(i, i + len(m.group(0)))
                i += len(m.group(0))
            else:
                i += 1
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
        self.code_lines = blank_non_code(self.text).split("\n")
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


# ---------------------------------------------------------------------------
# Generated CALLERS table: scan, render, parse.
#
# The committed table between GENERATED_BEGIN/GENERATED_END is a
# mechanical rendering of `scan(root)`: one row per attributed hit
# line, sorted by (path, line), carrying the site, the call text,
# the battery labels and the scanner's production/test class. The
# gate (`check-callers.py`) is exact equality of the committed
# mechanical cells against a fresh regeneration, so a hand-edited
# or stale anchor - a wrong line, wrong call text, a missing or an
# extra row - fails with a diff instead of being validated claim by
# claim. The trailing Notes column is hand-written prose (former
# disposition text, carried across regenerations by
# `generate-callers.py`); the gate does not parse it.
# ---------------------------------------------------------------------------
GENERATED_BEGIN = "<!-- generated:begin -->"
GENERATED_END = "<!-- generated:end -->"
TABLE_HEADER = "| Site | Call | Battery labels | Class | Notes |"
TABLE_SEPARATOR = "|------|------|---------------|-------|-------|"


def canonical_call(text):
    """Call text as rendered: stripped, tabs folded to single spaces."""
    return text.strip().replace("\t", " ")


def compile_patterns(patterns):
    """Compile battery patterns once, before any grep runs.

    A pattern that is invalid Python `re` raises here (`re.error`)
    instead of being swallowed per line by the attribution loop,
    which would silently drop every label it should have produced.
    """
    return [
        (entry[0], re.compile(entry[1]),
         re.compile(entry[2]) if len(entry) > 2 else None)
        for entry in patterns
    ]


def attribute_patterns(compiled, path, text):
    """Battery labels for one hit line from pre-compiled patterns."""
    labels = []
    for label, pattern, scope in compiled:
        if scope is not None and not scope.search(path):
            continue
        if pattern.search(text):
            labels.append(label)
    return labels


# Shared crates whose owner swap deleted the old copy: their surviving
# implementation stays inside the battery universe (directory prefixes
# with a trailing slash; every other crates/shared/ path stays out).
# Each later owner swap extends this tuple, never the exclusion.
SWITCHED_SHARED_CRATES = ("crates/shared/scopekit-uprobe-multi/",)


def scan(root):
    """Every attributed battery hit line in the tree, sorted.

    Returns [(path, line, call_text, labels, klass)] with one entry
    per hit line: labels is the sorted union of the exact and
    coverage labels attributed to the line, klass is "prod" or
    "test" by the scanner's own test-span attribution (never a
    hand-written claim). Comments and `use` lines are noise, as in
    the gate's original layers. Syntax labels are attributed on
    the code-only line (string/comment contents blanked, format
    captures kept); LITERAL_LABELS are attributed on the raw line.
    The universe is `src/` + `crates/` minus exactly
    `crates/shared/` (post-filtered by prefix, so a `shared/`
    directory anywhere else stays in scope), except the switched
    shared crates in SWITCHED_SHARED_CRATES below: an owner swap
    deletes the old copy, so the surviving implementation must
    stay inside the battery universe.
    """
    models = {}

    def model(path):
        if path not in models:
            models[path] = FileModel(root, path)
        return models[path]

    def is_noise(path, lno, text):
        if text.strip().startswith("//"):
            return True
        try:
            spans = model(path).use_spans
        except OSError:
            spans = []
        return any(s <= lno <= e for s, e in spans)

    def run_grep(patterns):
        # Plain groups: valid in both ERE (grep) and Python re.
        # `(?:...)` is NOT valid ERE and silently degrades matching.
        combined = "|".join(f"({e[1]})" for e in patterns)
        out = subprocess.run(
            ["grep", "-rn", "-E", combined, "--include=*.rs",
             "src", "crates"],
            cwd=root, capture_output=True, text=True,
        )
        # Exit 1 is "no matches" (valid); exit > 1 is a degraded scan
        # (unreadable subtree, bad pattern, missing roots) whose
        # stdout may be empty or partial. Refuse loudly instead of
        # treating the truncated hit list as authoritative.
        if out.returncode not in (0, 1):
            raise RuntimeError(
                f"grep failed with exit code {out.returncode}: "
                f"{out.stderr.strip()[:300]}"
            )
        hits = []
        for mline in out.stdout.splitlines():
            parts = mline.split(":", 2)
            if len(parts) < 3:
                continue
            hits.append((parts[0], int(parts[1]), parts[2]))
        return hits

    found = {}
    for patterns in (EXACT_PATTERNS, COVER_PATTERNS):
        compiled_syntax = compile_patterns(
            [e for e in patterns if e[0] not in LITERAL_LABELS])
        compiled_literal = compile_patterns(
            [e for e in patterns if e[0] in LITERAL_LABELS])
        for path, lno, text in run_grep(patterns):
            if path == "crates/shared" or (
                path.startswith("crates/shared/")
                and not path.startswith(SWITCHED_SHARED_CRATES)
            ):
                continue
            code_lines = model(path).code_lines
            code_text = code_lines[lno - 1] if 1 <= lno <= len(code_lines) else text
            labels = attribute_patterns(compiled_syntax, path, code_text)
            labels += attribute_patterns(compiled_literal, path, text)
            if not labels:
                continue
            if is_noise(path, lno, text):
                continue
            klass = "test" if model(path).is_test_line(lno) else "prod"
            key = (path, lno)
            if key in found:
                _t, merged, _k = found[key]
                found[key] = (text, sorted(set(merged) | set(labels)), klass)
            else:
                found[key] = (text, sorted(set(labels)), klass)
    return [
        (path, lno, canonical_call(text), labels, klass)
        for (path, lno), (text, labels, klass) in sorted(found.items())
    ]


def escape_cell(text):
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def unescape_cell(text):
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in "\\|":
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def split_row(line):
    """Split a table row on unescaped pipes; cells keep their escapes."""
    cells, buf, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            buf.append(line[i:i + 2])
            i += 2
        elif c == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
        else:
            buf.append(c)
            i += 1
    cells.append("".join(buf).strip())
    # Outer pipes yield empty edge cells.
    if cells and cells[0] == "":
        cells = cells[1:]
    if cells and cells[-1] == "":
        cells = cells[:-1]
    return cells


def render_mechanical(path, lno, call, labels, klass):
    return (f"| `{path}:{lno}` | {escape_cell(call)} | "
            f"{','.join(labels)} | {klass} |")


def render_row(path, lno, call, labels, klass, notes=""):
    return (f"| `{path}:{lno}` | {escape_cell(call)} | "
            f"{','.join(labels)} | {klass} | {escape_cell(notes)} |")


def _site_re():
    return re.compile(r"^`((?:src|crates|tests)/[^*?\s]+\.rs):(\d+)`$")


def parse_generated(text):
    """Parse the generated region of CALLERS.md.

    Returns (rows, errors): rows are dicts with rowno/path/line/call/
    battery/klass/notes (call and notes unescaped; battery and klass
    raw cell text). An absent region parses as zero rows (the
    equality check then fails iff the scanner finds hits); a
    malformed region is an error, never a silent empty table. The
    second non-blank body line must be the table separator exactly
    (a missing or duplicated separator is an error, not a skipped
    line), and a site line with leading zeros is non-canonical.
    """
    lines = text.split("\n")
    begins = [i for i, l in enumerate(lines) if l.strip() == GENERATED_BEGIN]
    ends = [i for i, l in enumerate(lines) if l.strip() == GENERATED_END]
    if not begins and not ends:
        return [], []
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        return [], ["generated region markers are malformed "
                    "(need exactly one begin before one end)"]
    rows, errors = [], []
    body = lines[begins[0] + 1:ends[0]]
    seen_header = False
    seen_separator = False
    for off, line in enumerate(body):
        rowno = begins[0] + 2 + off
        if not line.strip():
            continue
        if not seen_header:
            if line.strip() != TABLE_HEADER:
                errors.append(f"CALLERS.md:{rowno}: generated table header "
                              f"mismatch: {line.strip()[:60]!r}")
            seen_header = True
            continue
        if not seen_separator:
            seen_separator = True
            if line.strip() != TABLE_SEPARATOR:
                errors.append(f"CALLERS.md:{rowno}: generated table separator "
                              f"mismatch: {line.strip()[:60]!r}")
                # Fall through: the offending line is still parsed as a
                # row below, so its own errors are reported as well.
            else:
                continue
        elif line.strip() == TABLE_SEPARATOR:
            errors.append(f"CALLERS.md:{rowno}: generated table separator "
                          f"mismatch (duplicate separator)")
            continue
        if not line.strip().startswith("|"):
            errors.append(f"CALLERS.md:{rowno}: generated region line is "
                          f"not a table row: {line.strip()[:60]!r}")
            continue
        cells = split_row(line.strip())
        if len(cells) != 5:
            errors.append(f"CALLERS.md:{rowno}: generated row has "
                          f"{len(cells)} cells, expected 5")
            continue
        m = _site_re().match(cells[0])
        if not m:
            errors.append(f"CALLERS.md:{rowno}: unparseable generated "
                          f"site cell {cells[0]!r}")
            continue
        if m.group(2) != str(int(m.group(2))):
            errors.append(f"CALLERS.md:{rowno}: non-canonical generated "
                          f"site cell {cells[0]!r} (leading zeros)")
            continue
        rows.append({
            "rowno": rowno, "path": m.group(1), "line": int(m.group(2)),
            "call": unescape_cell(cells[1]), "battery": cells[2],
            "klass": cells[3], "notes": unescape_cell(cells[4]),
        })
    if not seen_header:
        errors.append("generated region is empty (no table header)")
    elif not seen_separator:
        errors.append("generated table separator missing "
                      "(no separator line after the header)")
    return rows, errors


def committed_mechanical(row):
    return (f"| `{row['path']}:{row['line']}` | {escape_cell(row['call'])} "
            f"| {row['battery']} | {row['klass']} |")


def table_drift(committed_rows, hits):
    """(equal, diff_lines): committed mechanical cells vs regenerated.

    The diff is a unified diff of the canonical mechanical rows, so
    any drift - stale line, edited call text, missing or extra row -
    shows the exact rows that differ.
    """
    committed = [committed_mechanical(r) for r in committed_rows]
    regenerated = [render_mechanical(p, l, c, labels, k)
                   for p, l, c, labels, k in hits]
    if committed == regenerated:
        return True, []
    diff = list(difflib.unified_diff(
        committed, regenerated, fromfile="committed", tofile="regenerated",
        lineterm=""))
    return False, diff


def generated_region_lines(rows_with_notes):
    lines = [TABLE_HEADER, TABLE_SEPARATOR]
    for path, lno, call, labels, klass, notes in rows_with_notes:
        lines.append(render_row(path, lno, call, labels, klass, notes))
    return lines


def replace_region(text, region_lines):
    """Splice region_lines between the generated markers.

    Absent markers append the region at end of file (the gate then
    owns it); prose outside the markers is preserved byte for byte.
    """
    lines = text.split("\n")
    begins = [i for i, l in enumerate(lines) if l.strip() == GENERATED_BEGIN]
    ends = [i for i, l in enumerate(lines) if l.strip() == GENERATED_END]
    block = [GENERATED_BEGIN, *region_lines, GENERATED_END]
    if begins and ends and len(begins) == 1 and len(ends) == 1 and ends[0] > begins[0]:
        return "\n".join(lines[:begins[0]] + block + lines[ends[0] + 1:])
    if not text.endswith("\n"):
        text += "\n"
    return text + "\n" + "\n".join(block) + "\n"
