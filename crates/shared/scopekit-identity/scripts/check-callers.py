# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-identity (module `dev`).

The `dev` job is cross-domain device conversion: kernel-word/pair and
st_dev-word/pair in both directions. Every production line that performs
one is a machine record; every record has exactly one site row in
CALLERS.md; every site row matches a live record. Test-span lines are
never inventoried per hit: TEST blanket rows cover them by file glob,
and a blanket that covers nothing (or a production line hiding under
one) fails.

Hit universe: lines matching PATTERNS in `*.rs` under `src/`, `crates/`
(including every sibling `crates/shared/<crate>`, minus only this
crate's own directory) and `tests/`, after blanking strings, chars
and comments. One record per (line, pattern). Boundaries are exact
`pathlib` Path equality, never string prefixes: the self exclusion
is Path identity (the path itself or a parent of it), and every
scanned sibling tree must exactly equal a workspace member
enumerated from the root Cargo.toml `[workspace] members` list
(anything else is the typed unlisted-tree refusal).
Sibling-crate hits are records like any other: when a sibling with
conversions joins, the integrator rows it (OUT/reconcile) at join
instead of the checker going blind.
`Device {` literals, `.major`/`.minor` reads, maps/mountinfo text
splitting and hex/decimal parses are NOT conversions and are outside
this universe by design (see CALLERS.md "Boundary"); the file/parser
inventories own them.
`libc` conversions are resolved through the file's own imports, not
by spelling alone, and unknown shapes are records or refusals,
never silent except for the documented residuals below: single,
grouped, nested and multi-line `use` trees and item and module
renames are expanded per file, so bare `major(`/`minor(`/`makedev(`
calls and module-alias-qualified calls are records under their own
kinds; any other qualified `X::major|minor|makedev` occurrence
(call or value use) is suspect for review; a bare call with no
binding is suspect unless the file defines that name (positive
local proof: an import cannot bind the same name or the file would
not compile, and no glob can smuggle a binding — see below); a
bound local in value position records (the conversion escapes as a
value); and every import binding a conversion name records on its
own line (the backstop: the import may feed a re-export or a value
use no call shape names). Glob spellings are never parsed: the
star rule is lexical — any `*` in use-tree text with no quote
character refuses (no tokenizer, so Unicode and `$crate`
spellings refuse like any other) unless the file is on
GLOB_ALLOWLIST with a one-line reason plus the exact vetted
use-statement texts as pins (any unpinned star refuses as stale;
a star tree naming a conversion refuses absolutely, even pinned).
NOBARE reasons are re-verified at every scan; VETTED reasons are
human vetting, and the vetting — not the checker — covers
whatever a skipped glob binds. Any code-position raw identifier
spelling a tracked conversion name refuses (the matchers cannot
see through `r#`).
Canonical `libc::name` paths match as token sequences
(whitespace/comments around `::` are insignificant, and a `::`
break across one line break still resolves). Bindings are
file-wide and shadowing is not modeled (deliberate
over-approximation: a fn-local import applies to the whole file
and a rebinding still records, so a spurious record forces a
human-vetted row rather than a miss). Any `libc`-rooted import the
parser cannot fully resolve — and any unparseable import
mentioning a conversion name — is a typed refusal, never a silent
skip. Documented residuals (the only silence the design admits):
macro-generated conversions; callee shapes broken across more than
one line break; `r##`-style raw-string contents, which the blanker
cannot see (a conversion hidden in a raw string is invisible, and
a mention there can misread as code); and bare conversion names in
pure value position with no import binding (uncompilable as a
conversion unless a macro or a glob provides it — macros are the
residual above, and globs refuse unless vetted).

Row grammar:
  site rows (6 cells, under `## Site inventory`):
    | `path:line` | `symbol` | `kind` | target | DISP[ reason] | notes |
    - kind: backticked `exact:<label>` naming the matched pattern.
    - symbol: backticked enclosing `fn` (recomputed; must match).
    - target: backticked `dev::Item` that must exist in this crate
      (PORTED/SERVED/SHAPE), or bare `-` (STAYS/OUT/NOT).
    - disposition: first word PORTED/SERVED/SHAPE/STAYS/OUT/NOT.
  blanket rows (3 cells, under `## Test blankets`):
    | `glob` | TEST reason | notes-or-empty |
    - glob: backticked path glob covering >= 1 test record. A blanket
      never excuses a production row.

The file universe (module `file`) runs the same closure on its own
patterns, sections and verdict: `FILE_PATTERNS` (ported nouns plus
each `fn` definition and every `name(` call, with the three
broad spellings scoped to the files that can carry them), `## File
site inventory` / `## File test blankets` sections with the same
row grammar (targets are `file::Item` or `file::sub::Item`), and
the `ok-file` verdict with its own four counts. `MIRRORS.toml`
cross-checks PORTED/SHAPE definition rows from both universes.

MIRRORS.toml cross-check: PORTED rows whose marker sits at an item
declaration must equal the `MIRRORS.toml` rows both ways (same rule as
`scripts/dev/mirror-check.py`), the named old/copy items must resolve
exactly once, and the frozen copy must be token-identical to the old
item (comments/whitespace/visibility ignored). `MIRRORS.fragments.toml`
rows (typed source spans for ported fragments) are enforced the same
way: the enclosing item resolves once, the span lies in its body, and
the frozen text matches the old lines exactly (trailing whitespace
ignored, indentation significant).

Exit 0 iff all checks pass. `--emit-records` prints the universe as TSV.
Deterministic output (stable sorts).
"""

import argparse
import fnmatch
import os
import re
import sys
import tomllib
from collections import Counter
from pathlib import PurePosixPath

LANE_DIR = "crates/shared/scopekit-identity"
CALLERS = f"{LANE_DIR}/CALLERS.md"
MIRRORS = f"{LANE_DIR}/MIRRORS.toml"
FRAGMENTS = f"{LANE_DIR}/MIRRORS.fragments.toml"
CRATE_SRC = f"{LANE_DIR}/src"

SITE_SECTION = "## Site inventory"
BLANKET_SECTION = "## Test blankets"

DISPOSITIONS = ("PORTED", "SERVED", "SHAPE", "STAYS", "OUT", "NOT")

PATTERNS = [
    ("from_kdev", re.compile(r"\bfrom_kdev\b")),
    ("to_kdev", re.compile(r"\bto_kdev\b")),
    ("kernel_dev", re.compile(r"\bkernel_dev\b")),
    ("stat_dev_pair", re.compile(r"\bstat_dev_pair\b")),
    # Canonical libc paths match as token sequences: Rust paths are
    # token streams, so whitespace (or a blanked comment, which is
    # spaces by match time) around `::` is insignificant. A literal
    # `libc::name` match would miss `libc:: major` while the dynamic
    # matcher discarded it as statically owned: a silent hole.
    ("libc-major", re.compile(r"\blibc\s*::\s*major\b")),
    ("libc-minor", re.compile(r"\blibc\s*::\s*minor\b")),
    ("libc-makedev", re.compile(r"\blibc\s*::\s*makedev\b")),
    ("kdev-decode-arith", re.compile(r">>\s*20\)\s*&\s*0xfff\b")),
    # Same-line encode: `(pair << 20) | minor`. The pipe must follow
    # the paren directly: a bare `|` test would catch closure pipes
    # (`take(1 << 20).map(|i| ...)`).
    ("kdev-encode-arith", re.compile(r"<<\s*20\)\s*\|")),
    # Continued encode: `(pair << 20)` at end of line with the pair
    # words on it (the `|` lives on the next line). Size constants
    # (`.set_len(2 << 20)`) never carry pair words.
    ("kdev-encode-cont", re.compile(r"<<\s*20\)\s*$")),
]
ENCODE_CONT_WORDS = re.compile(r"\bmajor\b|\bminor\b")
LIBC_CONVERSIONS = ("major", "minor", "makedev")
PATTERN_LABELS = {label for label, _ in PATTERNS}
# Dynamic per-file libc kinds (import-resolved spellings): bare calls
# through an import, calls through a tracked module alias, any other
# qualified `X::major|minor|makedev` occurrence (call or value use,
# vetted per row), imports binding a conversion name (the backstop:
# a conversion imported here may be re-exported or passed as a
# value where no call shape is visible), and value uses of a bound
# local (taking the conversion as a value, not calling it).
DYNAMIC_LIBC_KINDS = frozenset(
    [f"{form}-{name}" for form in ("bare", "alias", "import", "value") for name in LIBC_CONVERSIONS]
    + [f"suspect-{name}" for name in LIBC_CONVERSIONS]
)
CALL_KIND_LABELS = PATTERN_LABELS | DYNAMIC_LIBC_KINDS

FILE_SITE_SECTION = "File site inventory"
FILE_BLANKET_SECTION = "File test blankets"


def _verb(name):
    """A ported verb: its `fn` definition plus every `name(` call."""
    return re.compile(rf"\bfn\s+{name}\b|\b{name}\s*\(")


# File universe: (label, regex, paths-or-None). `paths` scopes spellings
# too broad to match everywhere (`fn open`, `fn identity`, `.identity(`)
# to the files that can carry the ported item; None matches everywhere.
# Noun-closure safety: `MapFilesDir` is named in exactly
# file_proofs_keys.rs, sweep_attribution.rs and tests, so a new naming
# file reds the noun universe first and the scope extends with it.
FILE_PATTERNS = [
    # Nouns: the ported shapes and their quota of carriers.
    ("file-identity", re.compile(r"\bFileIdentity\b"), None),
    ("mapped-file", re.compile(r"\bMappedFile\b"), None),
    ("allowlist", re.compile(r"\bKEY_IS_IDENTITY_FILESYSTEMS\b"), None),
    ("map-files-dir", re.compile(r"\bMapFilesDir\b"), None),
    ("self-mapping", re.compile(r"\bSelfMapping\b"), None),
    ("probe-trait", re.compile(r"\bSelfMappingProbe\b"), None),
    ("kernel-probe", re.compile(r"\bKernelSelfMappingProbe\b"), None),
    ("probe-budget", re.compile(r"\bProbeBudget\b"), None),
    ("unbounded-budget", re.compile(r"\bUnboundedProbeBudget\b"), None),
    ("fallback-enum", re.compile(r"\bSelfMappedFallback\b"), None),
    ("map-refusal", re.compile(r"\bMapFilesRefusal\b"), None),
    ("pin-refusal", re.compile(r"\bPinMapFilesRefusal\b"), None),
    ("range-verdict", re.compile(r"\bRangeProofVerdict\b"), None),
    ("guard-outcome", re.compile(r"\bGuardOutcome\b"), None),
    ("mapped-probe", re.compile(r"\bMappedProbe\b"), None),
    ("mapping-key", re.compile(r"\bMappingFileKey\b"), None),
    ("bpf-member-key", re.compile(r"\bMemberFileKey\b"), None),
    ("bpf-instance-key", re.compile(r"\bInstanceFileKey\b"), None),
    ("inspected-key", re.compile(r"\bInspectedFileKey\b"), None),
    ("hint-identity", re.compile(r"\bOpenedHintIdentity\b"), None),
    ("file-pin", re.compile(r"\bPin\b"), None),
    # Verbs: definitions plus calls.
    ("key_is_identity", _verb("key_is_identity"), None),
    ("may_retain", _verb("may_retain"), None),
    ("is_overlay_or_unproven", _verb("is_overlay_or_unproven"), None),
    ("map_files_identity", _verb("map_files_identity"), None),
    ("map_files_entry_identity", _verb("map_files_entry_identity"), None),
    ("map_files_entry_file", _verb("map_files_entry_file"), None),
    ("write_map_files_name", _verb("write_map_files_name"), None),
    ("self_mapped_file", _verb("self_mapped_file"), None),
    ("self_mapped_identity", _verb("self_mapped_identity"), None),
    ("check_same_scanned_file", _verb("check_same_scanned_file"), None),
    ("pin_of", _verb("pin_of"), None),
    ("pin_of_fd", _verb("pin_of_fd"), None),
    ("pin_from_stat", _verb("pin_from_stat"), None),
    ("pin_from_metadata", _verb("pin_from_metadata"), None),
    ("fd_is_on_overlayfs", _verb("fd_is_on_overlayfs"), None),
    ("fd_is_on_btrfs", _verb("fd_is_on_btrfs"), None),
    ("fd_is_on_overlayfs_checked", _verb("fd_is_on_overlayfs_checked"), None),
    ("fd_is_on_btrfs_checked", _verb("fd_is_on_btrfs_checked"), None),
    ("on_overlayfs", _verb("on_overlayfs"), None),
    ("fd_fstatfs_type", _verb("fd_fstatfs_type"), None),
    ("fstatfs_failed", _verb("fstatfs_failed"), None),
    ("has_mappable_bytes", _verb("has_mappable_bytes"), None),
    ("kernel_maps_key_for", _verb("kernel_maps_key_for"), None),
    ("kernel_maps_key", _verb("kernel_maps_key"), None),
    ("read_self_maps_key_for", _verb("read_self_maps_key_for"), None),
    ("read_self_maps_key_for_reader", _verb("read_self_maps_key_for_reader"), None),
    ("opened_file_matches_maps", _verb("opened_file_matches_maps"), None),
    ("unresolved_fd_matches_maps", _verb("unresolved_fd_matches_maps"), None),
    ("self_mapped_fallback_detailed", _verb("self_mapped_fallback_detailed"), None),
    ("self_mapped_fallback_key", _verb("self_mapped_fallback_key"), None),
    ("check_opened_key", _verb("check_opened_key"), None),
    ("check_unresolved_key", _verb("check_unresolved_key"), None),
    ("opened_key_mismatch", _verb("opened_key_mismatch"), None),
    ("restated_fd_key", _verb("restated_fd_key"), None),
    ("learned_retry_maps_key", _verb("learned_retry_maps_key"), None),
    ("map_files_open_proven", _verb("map_files_open_proven"), None),
    ("open_object_with_map_files_fallback", _verb("open_object_with_map_files_fallback"), None),
    ("map_files_fallback_triggered", _verb("map_files_fallback_triggered"), None),
    ("pin_map_files_fallback_triggered", _verb("pin_map_files_fallback_triggered"), None),
    ("pin_map_files_fallback", _verb("pin_map_files_fallback"), None),
    ("pin_proof_outcome", _verb("pin_proof_outcome"), None),
    ("pin_proof_assembly", _verb("pin_proof_assembly"), None),
    ("pin_proof_ranges", _verb("pin_proof_ranges"), None),
    ("pin_fallback_ranges", _verb("pin_fallback_ranges"), None),
    ("path_is_deleted_marker", _verb("path_is_deleted_marker"), None),
    ("entry_is_deleted_marker", _verb("entry_is_deleted_marker"), None),
    ("range_proof_verdict", _verb("range_proof_verdict"), None),
    ("mapped_file_guard", _verb("mapped_file_guard"), None),
    ("original_file_witness_required", _verb("original_file_witness_required"), None),
    ("same_kernel_file", _verb("same_kernel_file"), None),
    ("ordinary_identity_equal", _verb("ordinary_identity_equal"), None),
    ("same_open_file", _verb("same_open_file"), None),
    ("overlay_identity_equal", _verb("overlay_identity_equal"), None),
    ("parse_probed_maps_line", _verb("parse_probed_maps_line"), None),
    ("split_field", _verb("split_field"), None),
    ("parse_hex_field", _verb("parse_hex_field"), None),
    ("parse_decimal_field", _verb("parse_decimal_field"), None),
    ("file_inodes_are_unique", _verb("file_inodes_are_unique"), None),
    ("filesystem_without_unique_inodes", _verb("filesystem_without_unique_inodes"), None),
    ("from_metadata", _verb("from_metadata"), None),
    ("directory_metadata", _verb("directory_metadata"), None),
    ("opened_hint_identity", _verb("opened_hint_identity"), None),
    ("probe_expired", _verb("probe_expired"), None),
    ("probe_allowed_io", _verb("probe_allowed_io"), None),
    ("probe_spend", _verb("probe_spend"), None),
    ("probe_record_io", _verb("probe_record_io"), None),
    # Scoped spellings (see the note above).
    (
        "map-files-open-def",
        re.compile(r"\bfn\s+open\s*\("),
        ["src/discovery/identity/file_proofs_keys.rs"],
    ),
    (
        "map-files-identity-def",
        re.compile(r"\bfn\s+identity\s*\("),
        ["src/discovery/identity/file_proofs_keys.rs"],
    ),
    (
        "map-files-identity-call",
        re.compile(r"\.identity\s*\("),
        [
            "src/discovery/identity.rs",
            "src/discovery/sweep_attribution.rs",
        ],
    ),
    ("file-of-def", re.compile(r"\bfn\s+of\s*\("), None),
]
FILE_PATTERN_LABELS = {label for label, _, _ in FILE_PATTERNS}

ATTR_CFG_TEST = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)")
ATTR_TEST = re.compile(r"#\s*\[\s*test\s*[\]\)]")
FN_RE = re.compile(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
USE_RE = re.compile(r"\buse\b")
EXTERN_CRATE_RE = re.compile(r"\bextern\s+crate\b")
MARKER_RE = re.compile(r"`([^`]+\.rs):(\d+)`")
DISP_RE = re.compile(r"^(PORTED|SERVED|SHAPE|STAYS|OUT|NOT)\b")
TEST_FILE_RE = re.compile(r"(^|/)(tests\.rs|[^/]*(_tests|_cells|fixture)[^/]*\.rs$)|(^|/)tests/")

GLOB_ALLOWLIST = {
    "crates/bpf-multi/src/lib.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/collect.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/fmtnorm.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/git.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/lib.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/moves.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use Container::*", "use VisDetail::*", "use VisDetail::*", "use super::*",)),
    "crates/devtools/movecheck/src/resolve.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/src/scan.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/movecheck/tests/corpus.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::child::*", "use self::child::*", "use self::child::*", "use super::*", "use super::*",)),
    "crates/devtools/regroup/src/apply.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/cargo.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/edits.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/files.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/lex.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/lift.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/shape.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/src/verify.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/comp_struct_type_changed/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/comp_struct_type_changed/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/ctor_swapped/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/ctor_swapped/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/extra_line_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/extra_line_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/import_comment_ok/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/import_comment_ok/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/insert_netcount_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/insert_netcount_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/insert_ok/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/insert_ok/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/relative_self_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/relative_self_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/struct_extra_field/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/struct_extra_field/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/thirdparty_tracked_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/thirdparty_tracked_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_badimport_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_badimport_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_basemalformed_no/base/src/engine.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::trace::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_basemalformed_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_basemalformed_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_malformed_no/base/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_malformed_no/head/src/engine.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::trace::*",)),
    "crates/devtools/regroup/tests/fixtures/corpus/use_malformed_no/head/src/user.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/discover/src/discover.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "crates/discover/src/discover/siblings_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/discover/src/discover/tests/alias_groups.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "crates/discover/src/isolation.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/discover/src/main.rs": ("VETTED: plain+external-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_discover::manifest::*",)),
    "crates/discover/tests/fixture_provider.rs": ("VETTED: plain+external-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_discover::manifest::*",)),
    "crates/discover/tests/selection_recovery.rs": ("VETTED: plain+external-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use p11scope_discover::manifest::*",)),
    "crates/discover/tests/softhsm.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use p11scope_discover::manifest::*",)),
    "crates/discover/tests/stub_pool_first_mint.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use p11scope_discover::manifest::*",)),
    "crates/discover/tests/version_matrix.rs": ("VETTED: plain+external-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use p11scope_discover::manifest::*",)),
    "crates/ebpf-common/src/counter_policy.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/evidence_table.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/inventory_callers.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/inventory_callers/entry/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/inventory_info.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/inventory_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/lib.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "crates/ebpf-common/src/live_drain_model.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/object_capture/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/object_flow.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/object_journal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/object_policy/tests.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use ObjectAction::*", "use super::*",)),
    "crates/ebpf-common/src/object_wire/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf-common/src/stop_gate_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/counter_bank_proof.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/image_bank_proof.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/inventory.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/inventory_callers.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/inventory_info.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/ebpf/src/journal_roots.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use crate::*",)),
    "crates/manifest/src/elf_agreement_edge_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/elf_agreement_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/elf_exports_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/elf_hash_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/elf_tables.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/identity.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "crates/manifest/src/identity/tests.rs": ("VETTED: plain+self-glob; bare tokens are other (parameter name; no glob target exports a conversion name)", ("use super::*",)),
    "crates/manifest/src/io_capped.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/lib.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use manifest::*",)),
    "crates/manifest/src/loader_view_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/src/manifest.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "crates/manifest/src/maps.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "crates/manifest/src/ranged_walk_tests.rs": ("NOBARE: plain+self-glob+plain+external-glob; no bare conversion token", ("use super::*", "use crate::ranged::*")),
    "crates/manifest/src/validate.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use crate::manifest::*",)),
    "crates/manifest/tests/elf/bounded.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/elf/hash_proof.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/elf/needed_views.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/elf/tables.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/hash_authority/chosen_table_proofs.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/hash_authority/entry_bindings.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/identity/bounded_races.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/manifest/tests/validate.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use p11scope_manifest::manifest::*",)),
    "crates/shared/scopekit-cgroup/src/walk/limits.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-cgroup/src/walk/outcome.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-cgroup/src/walk/stream.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/clock.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/credit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/metered.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/probe.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/sites.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/stride.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/src/test_hook.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-credit/tests/support/cases_credit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::harness::*",)),
    "crates/shared/scopekit-credit/tests/support/cases_more.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::harness::*",)),
    "crates/shared/scopekit-credit/tests/support/cases_stride.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::harness::*",)),
    "crates/shared/scopekit-credit/tests/support/cases_time.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::harness::*",)),
    "crates/shared/scopekit-elf/src/bounds.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/bytes.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/classify.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/error.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/exports.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/interp.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/layout.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/mapped.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/needed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/presence.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/snapshot.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-elf/src/strtab.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-heldfile/src/budget.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-heldfile/src/hash.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-heldfile/src/open.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-heldfile/src/read.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-heldfile/src/rooted.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/allocator.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/caps.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/fd.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/label.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/lease.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/src/userns.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-hostenv/tests/support/mod.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/cgroup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/error.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/fdinfo.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/maps.rs": ("VETTED: plain+self-glob; bare tokens are field+other (glob target binds no libc conversion name; its from_kdev/to_kdev are the OUT rows in CALLERS.md)", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/maps_read.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/metered.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/mountinfo.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/ns.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/proc_dir.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/stat.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-procfs/src/status.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "crates/shared/scopekit-uprobe-multi/src/lib.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/allocator.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/app_hint.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::clock::*", "use self::links::*", "use self::load::*", "use self::probes_multi::*", "use self::probes_single::*", "use self::retire::*", "use self::session::*", "use self::snapshot::*",)),
    "src/attach/async_value_flags_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/cleanup_worker.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/cleanup_worker_concurrency_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/cleanup_worker_live_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/clock.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/continuation_guard_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::budgets::*", "use self::collect::*", "use self::directory::*", "use self::io::*", "use self::refusal::*", "use self::spec::*",)),
    "src/attach/counter_banks/budgets.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/collect.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/directory.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/io.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/refusal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/spec.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_banks/tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/counter_banks/tests/envelope_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/counter_generation.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/detailed_identity/cgroup_budget_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/detailed_identity/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/global_retirement.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/global_retirement_fixture.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/global_retirement_merge_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/global_retirement_retained_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/global_retirement_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/host_btf.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::iter_sys::*", "use self::loader::*", "use self::probe::*", "use self::reader::*", "use self::records::*",)),
    "src/attach/identity_iter/iter_sys.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter/loader.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter/probe.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter/reader.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter/records.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/identity_iter/tests.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use ScriptOutcome::*", "use ScriptOutcome::*", "use ScriptOutcome::*", "use super::*",)),
    "src/attach/image_bank_proof.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/image_query.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "src/attach/image_query/absence_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/image_query/forwarding_tests.rs": ("NOBARE: plain+self-glob+plain+enum-glob; no bare conversion token", ("use super::*", "use ImageQueryRefusal::*", "use ImageQueryRefusal::*", "use ImageQueryRefusal::*", "use ImageQueryRefusal::*")),
    "src/attach/image_query/parse_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/image_query/scan_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/instance_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/inventory.rs": ("NOBARE: plain+enum-glob; no bare conversion token", ("use InventoryPreparation::*", "use InventoryProgramKind::*", "use InventoryProgramKind::*",)),
    "src/attach/inventory/activation/evidence_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/activation/exit_retention_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/activation/privileged_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/inventory/activation/retirement_concurrency_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/activation/tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/inventory/callers/tests.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use InventoryPreparation::*", "use InventoryPreparation::*", "use super::*",)),
    "src/attach/inventory/capture.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/capture/cgroup_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/capture/health_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/capture/privileged_tests.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "src/attach/inventory/capture/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/privileged_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/inventory/tests.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use InventoryPreparation::*", "use InventoryProgramKind::*", "use InventoryProgramKind::*", "use InventoryProgramLoad::*", "use super::*",)),
    "src/attach/lifecycle_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/lifecycle_tests/exec_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/links.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/load.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/member_stop.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/attach/member_stop/watchdog.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/multi_host.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/native_retirement_fixture.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/native_retirement_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/object_stop.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/pid_continuity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/attach/probes_multi.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/probes_single.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/reexec_diagnostic.rs": ("NOBARE: plain+external-glob+plain+self-glob; no bare conversion token", ("use enabled::*", "use super::super::*",)),
    "src/attach/retire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed/baseline_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed/caller_image_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed/lifecycle.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed/multi.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/selected_detailed/wire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/attach/session.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use SessionPreparation::*", "use super::*",)),
    "src/attach/snapshot.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/stop_gate.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/attach/tests.rs": ("VETTED: plain+enum-glob+plain+external-glob+plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use SessionPreparation::*", "use SessionPreparation::*", "use p11scope_manifest::manifest::*", "use super::*", "use super::InPlaceDowngradeRefusal::*",)),
    "src/caller_metadata.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/acquisition.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/consumer.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/presentation.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/runtime/job.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/runtime/job_test_support.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/runtime/work_lane.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caller_metadata/runtime_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/capacity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/caps.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/cli.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/cli_module_only_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/async_global_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/attribution.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::adapter_types::*", "use self::aggregates::*", "use self::caller_identity::*", "use self::clock::*", "use self::cold_admission::*", "use self::gaps_retirement::*", "use self::limits_mutations::*", "use self::module_records::*", "use self::process_identity::*", "use self::unbound_images::*", "use self::unbound_records::*",)),
    "src/discovery/caller_registry/adapter_types.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/aggregates.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/caller_adapter_admit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/caller_adapter_lifecycle.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/caller_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/cold_admission.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/gaps_retirement.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input.rs": ("NOBARE: plain+external-glob+plain+self-glob; no bare conversion token", ("use reference::*", "use self::admission_entry::*", "use self::admitted_types::*", "use self::evidence_tail::*", "use self::instance_retirement::*", "use self::instance_state::*", "use self::joint_grant_storage::*", "use self::joint_grants::*",)),
    "src/discovery/caller_registry/instance_input/admission_entry.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/admitted_types.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/evidence_tail.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/input_accessors.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/instance_apply.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/instance_fold.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/instance_invalidate.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/instance_retirement.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/instance_state.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_delivery.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_ending_reason_tests.rs": ("NOBARE: grouped+enum-glob; no bare conversion token", ("use crate::semantics_objects::journal::JournalGap::{self, *}",)),
    "src/discovery/caller_registry/instance_input/joint_feeds.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_grant_storage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_grant_storage_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_grants.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_reduce.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_registration.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/joint_staging.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::support_unlinked::*", "use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_backlog.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_capacity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_drains.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_evict.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_grants.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_keyindex.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_latch.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_lattice.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_linkage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_meter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_negscope.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/jut_retry.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/journal_unavailable_tests/support_unlinked.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/object_tail_binding_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/reference.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/staged_disposal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/instance_input/staged_disposal_gate_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/limits_mutations.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/module_init.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/module_records.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/process_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_apply.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_apply_edges.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_basics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_gaps.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_intake.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_publish.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_unbound.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/registry_views.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::support_helpers::*", "use self::support_scripted::*", "use self::support_unbound::*", "use super::*",)),
    "src/discovery/caller_registry/tests/support_helpers.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/support_scripted.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/support_unbound.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_absence.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_admission.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_aggregates_a.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_aggregates_b.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_custody.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_exe_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_folded_counts.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_gaps.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_launcher.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_publish.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/tests/tests_unbound.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/unbound_images.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/caller_registry/unbound_records.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/carried_fix3_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/cgroup_native_owner_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/cold_view_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/confirm_shards_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/coverage_retire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/d4_ext4_cells.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/d4_overlay_cells.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/d4_population_cells.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/d4_zombie_cells.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/demotion_retirement_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/elf_needed.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*", "use super::fixture::*",)),
    "src/discovery/elf_needed_loader_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::fixture::*", "use super::*")),
    "src/discovery/engine.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use self::carried::*", "use self::cgroup::*", "use self::finish::*", "use self::getter::*", "use self::graph::*", "use self::initial::*", "use self::initial_plan::*", "use self::leader_exit::*", "use self::learn::*", "use self::loader::*", "use self::loader_arm::*", "use self::owned_watch::*", "use self::pressure::*", "use self::records::*", "use self::refresh::*", "use self::resume_arm::*", "use self::retire::*", "use self::scan_orch::*", "use self::selection::*", "use self::telemetry::*", "use self::tick::*", "use self::trace::*", "use self::views::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/discovery/engine/carried.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/cgroup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/finish.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/getter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/getter/prefault.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/getter/skipped_exports.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/graph.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/initial.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/initial/formatting.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/initial/test_seeds.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/initial_plan.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*")),
    "src/discovery/engine/leader_exit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/learn.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/learn/test_support.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/loader.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/loader_arm.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/loader_arm_outcome.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/module_only.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/engine/owned_watch.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/owned_watch_revalidate.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/pressure.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/records.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/records_dispatch.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/refresh.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/resume_arm.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/retire.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use crate::render::PrearmWatchEnd::*", "use super::*",)),
    "src/discovery/engine/scan_orch.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/scan_orch_pin_probe.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/selection.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/skip_dedup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/telemetry.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/engine/tick.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/trace.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/unmatched_module_projection_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine/views.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine_cancellation_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine_counter_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/engine_tests.rs": ("VETTED: plain+enum-glob+plain+external-glob+plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use crate::discovery::identity::WaitCause::*", "use crate::discovery::identity::WaitCause::*", "use crate::discovery::identity::WaitCause::*", "use p11scope_manifest::manifest::*", "use p11scope_manifest::manifest::*", "use super::*", "use super::*",)),
    "src/discovery/exit_proof_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/exit_rescan_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/handle_table.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/hooks.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use self::file_proofs_identity::*", "use self::file_proofs_keys::*", "use self::file_proofs_mounts::*", "use self::file_proofs_open::*", "use self::manifest_pin::*", "use self::manifest_pin_read::*", "use self::pins_table::*", "use self::prearm_pin::*", "use self::retained::*", "use self::scanned_bind::*", "use self::scanned_bind_modules::*", "use super::*", "use super::*",)),
    "src/discovery/identity/conservative_copy.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::retire::*", "use self::selection::*", "use self::walker::*", "use super::*", "use super::*",)),
    "src/discovery/identity/conservative_copy/cursor_advance.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/cursor_reclaim.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/retire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::cursor::*", "use self::inputs::*", "use self::rebind_drains::*", "use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind/cursor.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind/cursor_bind.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind/inputs.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind/rebind_drains.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/scanned_rebind/rebind_reclaim.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/selection.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/conservative_copy/walker.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/file_proofs_identity.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/identity/file_proofs_keys.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/identity/file_proofs_mounts.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/identity/file_proofs_open.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/identity/manifest_pin.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/manifest_pin_read.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_aliases.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_basics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_mutations.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_resolve.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_retire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_table.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/pins_views.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/prearm_pin.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/prearm_pin/ifunc_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/retained.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/scanned_bind.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/scanned_bind_modules.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/identity/tests/refusal_shield.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/identity_raw_key_index_tests.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/info_evidence_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/instances_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*", "use super::*")),
    "src/discovery/inventory.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory/image_guard.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_attach_set.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/inventory_claims_tests.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/inventory_coordinator.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/catalog.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/inventory_coordinator/counts.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/diagnostics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/exec_stash.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/fold.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/inventory_coordinator/info.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/leader_exit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/metadata.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/native_owner.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/notes.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/prearm_identity.rs": ("NOBARE: held-fd watch coordinator imports parent context; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/publication.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/semantics.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use p11scope_manifest::manifest::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/semantics/finalizer.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/semantics/joint.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/semantics/promotion.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/inventory_coordinator/semantics/promotion/capacity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/tests/prearm_identity_tests.rs": ("NOBARE: test imports parent coordinator fixtures; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/tests/successor_seed_exclusion_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::super::*",)),
    "src/discovery/inventory_coordinator/tests/successor_seed_scope_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/tests/successor_seed_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_coordinator/window.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_diagnostics_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/inventory_owner_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/inventory_workload_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "src/discovery/kernel_identity_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/loader.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/loader_ack.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/loader_lifetime.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/loader_outcome.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/member_stop.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/member_stop_charge_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/native_binding/metadata.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/native_binding_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/noise.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/o2c_deferral_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/overlay_witness.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/pause.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/prefault_gate_seam_tests.rs": ("VETTED: plain+self-glob; bare major/minor are locals (glob target defines no conversion)", ("use super::*",)),
    "src/discovery/pressure_native_tests.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/pressure_suffix_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/proof_stats.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/publication_tests.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/quantum_prefault_tests.rs": ("VETTED: plain+self-glob; bare major/minor are struct fields (glob target defines no conversion)", ("use super::*",)),
    "src/discovery/refresh_queue.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/reload_witness_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/discovery/resume_arm_frame_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/resume_arm_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/reuse_fence_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::acquire::*", "use self::bracket::*", "use self::budget::*", "use self::cache::*", "use self::decode::*", "use self::witness::*",)),
    "src/discovery/scan/acquire.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/scan/acquire/empty_maps.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/bracket.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/bracket/entry.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/budget.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*")),
    "src/discovery/scan/cache.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/scan/cache/eviction.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/cache/proof_charge.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/decode.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/scan/tests.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/scan/tests/mountinfo_interrupt.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/tests/proof_meter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/tests/resume_matrix.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/tests/witness.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scan/witness.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/scan_kthread_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/scheduler.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/sweep_attribution_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/sweep_shards_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/tabled_readiness_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/trace_system_seed_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/discovery/unbound_exe.rs": ("VETTED: plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use super::*",)),
    "src/discovery/view_ids.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor.rs": ("VETTED: plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use super::*",)),
    "src/doctor/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor/tests/checks.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor/tests/lanes.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor/tests/output.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor/tests/progress.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/doctor/tests/report.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/events.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are other (no glob target exports a conversion name)", ("use p11scope_ebpf_common::object_journal::*", "use super::*", "use super::*",)),
    "src/events/runtime_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/drain.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/events.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/live.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/mounts.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/proofs.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/startup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fanotify/tests/tail.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/fd_budget.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/first_use_probe/native.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/first_use_probe/tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/history_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inspect.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/inspect_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inspect_system.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use self::assemble::*", "use self::collect::*", "use self::identity::*", "use self::render::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::super::*")),
    "src/inspect_system/assemble.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inspect_system/collect.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inspect_system/identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inspect_system/inventory_cgroup.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "src/inspect_system/render.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/capture.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*")),
    "src/inventory/capture_sweep_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/capture_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/inventory/cgroup_runtime_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/inventory/dashboard_coverage_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/dashboard_run.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/dashboard_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/diagnostics_output.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/diagnostics_runtime_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/diagnostics_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/diff/compare.rs": ("VETTED: grouped+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::{\n    input::{self, Snapshot},\n    model::*,\n}",)),
    "src/inventory/diff/input_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::input::*",)),
    "src/inventory/driver.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/edge_stream_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/event_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/events.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/events_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/joint_stop_races_privileged_tests.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "src/inventory/manifest_e2e_tests.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use p11scope_manifest::manifest::*", "use super::*",)),
    "src/inventory/manifest_e2e_tests/churn_cell.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/mod.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::dashboard_run::*", "use self::driver::*", "use self::pass::*", "use self::seal::*", "use self::setup::*", "use self::terminal::*", "use super::*", "use super::*",)),
    "src/inventory/module_init_render_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/output_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/pass.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::coverage::*", "use self::keys::*", "use self::rows::*", "use self::snapshot::*",)),
    "src/inventory/present/coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present/keys.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present/reload_disclosure_privileged_tests.rs": ("VETTED: plain+external-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*",)),
    "src/inventory/present/render_index.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present/rows.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present/snapshot.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present_coverage_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present_key_ops_gaps_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present_key_ops_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/present_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/inventory/privileged_tests.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use p11scope_manifest::manifest::*", "use super::*",)),
    "src/inventory/privileged_tests/operator_diagnostics_wrap.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/inventory/promotion/lifecycle.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/promotion/state.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/promotion_driver_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "src/inventory/provider_info.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*", "use super::test_helpers::*")),
    "src/inventory/seal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/seal_readiness_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/semantics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/inventory/semantics/joint/machine.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/semantics/joint_cells.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/semantics/selected.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/semantics_tests.rs": ("VETTED: plain+enum-glob+plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use crate::inventory_semantics::AttachmentSite::*", "use crate::inventory_semantics::UnprovenSite::*", "use p11scope_manifest::manifest::*", "use super::*",)),
    "src/inventory/semantics_tests/initial_coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/setup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/terminal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/inventory/tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*",)),
    "src/inventory/tests/provider_info_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::test_helpers::*", "use super::*")),
    "src/key_operation_projection.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/key_operation_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use crate::key_operation_projection::contract::*", "use crate::key_operation_projection::contract::*",)),
    "src/keymeta.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use EvidenceTag::*", "use EvidenceTag::*", "use EvidenceTag::*", "use EvidenceTag::*", "use EvidenceTag::*", "use EvidenceTag::*", "use KeyFamily::*", "use super::*",)),
    "src/kinds.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/longrun.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/manifest_getter_failure_records_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/manifest_getter_retire_shape_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/manifest_input.rs": ("NOBARE: plain+external-glob+plain+self-glob; no bare conversion token", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "src/mechanism_names.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/memory_counters.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/metrics/counter_collector.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/counter_collector/tests/loss_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/counter_projection/tests/loss_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/counter_reader.rs": ("NOBARE: plain+external-glob+plain+self-glob; no bare conversion token", ("use bpf_map_type::*", "use bpf_map_type::*", "use super::*",)),
    "src/metrics/counter_reader/tests/loss_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/k0_live_cells.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/selected_detail.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/selected_detail/tests/bracket_close_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/selected_detail/tests/bracket_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/metrics/selected_detail_driver.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/observer_fatal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/output.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/pidns.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use self::build_entries::*", "use self::build_lower::*", "use self::build_manifest::*", "use self::build_pieces::*", "use self::conservative_budget::*", "use self::conservative_model::*", "use self::merge::*", "use self::model_policy::*", "use self::model_scope::*", "use self::model_slots::*", "use self::plan_state::*", "use self::refusal_admission::*", "use self::refusal_kinds::*",)),
    "src/plan/build_entries.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/build_lower.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/build_manifest.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/plan/build_pieces.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_budget.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_cursor.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_drain.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_measure.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_model.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/conservative_replicate.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/decoded_occurrence_count_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/plan/merge.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/model_scope.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/model_slots.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_conservative.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_extend.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_rebuild.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_retire.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_shed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_slots.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_state.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/plan_validate.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/refusal_admission.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/refusal_kinds.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/plan/tests.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "src/plan_selection_recovery_tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*",)),
    "src/prearm_module.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/prearm_module/health.rs": ("NOBARE: test imports parent watch-health types; no bare conversion token", ("use super::*",)),
    "src/process.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/process/cgroup_context.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/process/cold_view_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/process/leader_exit.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use LeaderExitObservation::*", "use super::*", "use super::*",)),
    "src/process/test_views.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/process/view_filesystem.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/process_access.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/catalogue.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/catalogue/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/deferral.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/gap.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/refusal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip/matchers.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip/tests/handoff.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip/tests/projections.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/records/skip/tests/tick_deferrals.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/regress071_privileged_tests/evidence_env.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/regress071_privileged_tests/hash.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use self::causes::*", "use self::discovery::*", "use self::json::*", "use self::live::*", "use self::verdict::*", "use super::*",)),
    "src/render/causes.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::super::*")),
    "src/render/discovery.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/json.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/json/latency.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/live.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/tests/controls.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/tick_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/verdict.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render/verdict/quiescence.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/render_lossless_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/ring_accounting.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::account_display::*", "use self::account_drain::*", "use self::account_metrics::*", "use self::account_quiesce::*", "use self::account_sched::*", "use self::account_tick::*", "use self::capture_profile::*", "use self::capture_trace::*", "use self::child::*", "use self::child_exec::*", "use self::handoff::*", "use self::handoff_seal::*", "use self::launch_env::*", "use self::launch_exec::*", "use self::launch_run::*", "use self::launch_signals::*", "use self::seal::*",)),
    "src/run/account_display.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/account_drain.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/account_metrics.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use crate::timing::StageKind::*", "use crate::timing::StageKind::*", "use super::*",)),
    "src/run/account_quiesce.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/account_sched.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/account_tick.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/cancellation.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/cancellation_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/capture_loop_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/capture_loop_tests/loss_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/capture_loop_tests/prearm_wiring.rs": ("NOBARE: test imports local Input variants; no bare conversion token", ("use Input::*",)),
    "src/run/capture_profile.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/capture_trace.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/child.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/child_exec.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/correction1_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/diagnostics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/handoff.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/handoff_seal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/launch_env.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/launch_exec.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/launch_run.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/launch_signals.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/root_fence_runtime.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/seal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/run/trace_identity_consumer_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/s1_tests/resource_probe.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use crate::semantics_edge::resources::*", "use super::*",)),
    "src/scope.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/scope/inventory_cgroup.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/scope/inventory_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests.rs": ("VETTED: plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*", "use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/joint_audit_fanout.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/joint_audit_handoff.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/joint_births_tail_meter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/joint_cells_machine.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/joint_handoff.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/initial_coverage.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/promotion_runtime.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/promotion_runtime/staging.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/provider_bindings.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/successor_replay.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/sem1_feed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/sem2_feed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/sem3_feed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/sem4_feed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/sem5_feed.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs": ("VETTED: plain+external-glob+plain+self-glob; bare tokens are field (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*", "use super::*",)),
    "src/semantics.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::*",)),
    "src/semantics_edge.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_edge/budget_tests.rs": ("NOBARE: plain+external-glob+plain+self-glob; no bare conversion token", ("use resources::*", "use super::*",)),
    "src/semantics_edge/resource_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_edge/resources.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_key_use.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use JournalGap::*", "use JournalGap::*", "use SealFailureDisposition::*", "use crate::semantics_objects::journal::LedgerRefusal::*", "use super::*", "use super::*",)),
    "src/semantics_objects/credit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/joint_driver.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use self::adapter::*", "use self::audit::*", "use self::births::*", "use self::ingest::*", "use self::seal::*", "use self::settle::*", "use self::taint::*",)),
    "src/semantics_objects/journal/adapter.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/audit.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/births.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/ingest.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/joint_audit.rs": ("NOBARE: plain+enum-glob; no bare conversion token", ("use JournalGap::*",)),
    "src/semantics_objects/journal/ledger.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/reservations.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/seal.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use BirthRefusal::*", "use crate::attach::BirthObservationRefusal::*", "use super::*",)),
    "src/semantics_objects/journal/settle.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/taint.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/semantics_objects/journal/tests.rs": ("VETTED: plain+enum-glob+plain+external-glob+plain+self-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use StraddleShape::*", "use StraddleShape::*", "use p11scope_ebpf_common::object_journal::*", "use p11scope_ebpf_common::object_journal::*", "use p11scope_ebpf_common::object_journal::*", "use p11scope_ebpf_common::object_journal::*", "use p11scope_manifest::manifest::*", "use super::*",)),
    "src/semantics_objects/state.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use SafeAttributeKind::*", "use SafeAttributeKind::*", "use SafeAttributeKind::*", "use SafeAttributeKind::*", "use SafeAttributeKind::*", "use super::*",)),
    "src/semantics_objects/tests/raw_disposition_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/shapes.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/sink.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/test_alloc.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/test_support/isolation.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/test_support/split_sources.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::testkit::*",)),
    "src/test_support/split_sources/modmap.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/test_support/split_sources/scan.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::super::testkit::*",)),
    "src/test_support/split_sources/spans.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*", "use super::super::testkit::*",)),
    "src/test_support/test_paths.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/test_support/typed_failure.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/timing.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/trace.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/trace/trace_identity_renderer_tests.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/trace_identity.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/uretprobe_hazard.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/userns.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "src/vendor_mechanisms.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/bpf_atomic_scrub_contracts/counter_pins_red.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::counter_pins::*", "use super::counter_pins_scan::*")),
    "tests/bpf_atomic_scrub_contracts/counter_pins_scan.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::counter_pins::*",)),
    "tests/bpf_load_feasibility.rs": ("NOBARE: plain+enum-glob+plain+self-glob; no bare conversion token", ("use aya_obj::ProgramSection::*", "use aya_obj::ProgramSection::*", "use super::*",)),
    "tests/capacity_populations.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/helper_metadata_residuals.rs": ("VETTED: plain+external-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*",)),
    "tests/hostile_inputs_manifest.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use p11scope_manifest::manifest::*",)),
    "tests/manifest_pinning.rs": ("VETTED: plain+external-glob; bare tokens are field+other (no glob target exports a conversion name)", ("use p11scope_manifest::manifest::*",)),
    "tests/module_only_cli.rs": ("NOBARE: plain+external-glob; no bare conversion token", ("use harness::*",)),
    "tests/support/mod.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/support/multi_host.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/support/transport_boundaries.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/checks_size.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/checks_tables.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/twins_plumbing.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/twins_ratchet.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/twins_scope.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/twins_size.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
    "tests/workspace_contracts/twins_tables.rs": ("NOBARE: plain+self-glob; no bare conversion token", ("use super::*",)),
}


RAW_OPEN_RE = re.compile(r'b?r(#*)"')


def blank_code(text):
    """Blank strings, chars and comments; keep newlines and braces."""
    out = []
    i = 0
    n = len(text)
    state = "code"  # code | line | block(depth) | str | char
    depth = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"
                out.append("  ")
                i += 2
            elif c == "/" and nxt == "*":
                state = "block"
                depth = 1
                out.append("  ")
                i += 2
            elif (c == "r" or (c == "b" and nxt == "r")) and not (
                i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
            ) and (raw_open := RAW_OPEN_RE.match(text, i)):
                # Raw (byte) string: no escapes, closed only by a quote
                # plus the same number of hashes. The content is
                # blanked (newlines kept) and the delimiters stay, like
                # an ordinary string, so brace counting never sees it.
                closer = '"' + "#" * len(raw_open.group(1))
                end = text.find(closer, raw_open.end())
                end = n if end == -1 else end
                out.append(text[i:raw_open.end()])
                out.append("".join("\n" if ch == "\n" else " " for ch in text[raw_open.end():end]))
                out.append(text[end:end + len(closer)])
                i = end + len(closer)
            elif c == '"':
                state = "str"
                out.append(c)
                i += 1
            elif c == "'":
                # A quote opens a char literal only for `'x'`,
                # `'\...'` and `'...'` shapes; otherwise it is a
                # lifetime (`&'a`) and stays code. Getting this wrong
                # eats braces and unbalances every later region.
                nxt2 = text[i + 2] if i + 2 < n else ""
                if nxt == "\\" or nxt2 == "'":
                    state = "char"
                out.append(c)
                i += 1
            else:
                out.append(c)
                i += 1
        elif state == "line":
            if c == "\n":
                state = "code"
                out.append(c)
            else:
                out.append(" ")
            i += 1
        elif state == "block":
            if c == "/" and nxt == "*":
                depth += 1
                out.append("  ")
                i += 2
            elif c == "*" and nxt == "/":
                depth -= 1
                out.append("  ")
                i += 2
                if depth == 0:
                    state = "code"
            elif c == "\n":
                out.append(c)
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "str":
            if c == "\\":
                # A `\<newline>` continuation must keep its newline:
                # dropping it renumbers every later line.
                if nxt == "\n":
                    out.append(" \n")
                else:
                    out.append("  ")
                i += 2
            elif c == '"':
                state = "code"
                out.append(c)
                i += 1
            elif c == "\n":
                out.append(c)
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "char":
            if c == "\\":
                if nxt == "\n":
                    out.append(" \n")
                else:
                    out.append("  ")
                i += 2
            elif c == "'":
                state = "code"
                out.append(c)
                i += 1
            elif c == "\n":
                # Not a char literal (a lifetime): restore is unnecessary
                # for brace counting; just return to code.
                state = "code"
                out.append(c)
                i += 1
            else:
                out.append(" ")
                i += 1
    return "".join(out)


def brace_depths(blanked_lines):
    """Brace depth at each line start (1-based index -> depth)."""
    depths = {}
    depth = 0
    for idx, line in enumerate(blanked_lines, start=1):
        depths[idx] = depth
        depth += line.count("{") - line.count("}")
    return depths


def test_regions(raw_lines, blanked_lines, depths):
    """Test-only line spans: `#[cfg(test)]`/`#[test]` items.

    The attribute's item is the next non-blank line (attributes and
    comments skipped). An item keyword (`mod`/`fn`/...) opens a
    balanced-brace region from its first `{` (`;` first means a
    brace-less item: the span is the attribute through that line).
    Anything else (a field or statement attribute) marks the
    attribute line through that one line only. Conservative toward
    production: a construct this misses needs a site row, which a
    human reviews, rather than silently blanket-covering.
    """
    regions = []
    total = len(blanked_lines)
    idx = 1
    while idx <= total:
        blank_here = blanked_lines[idx - 1]
        if not (ATTR_CFG_TEST.search(blank_here) or ATTR_TEST.search(blank_here)):
            idx += 1
            continue
        attr_line = idx
        item_line = None
        cursor = idx + 1
        while cursor <= total:
            candidate = blanked_lines[cursor - 1]
            if candidate.strip() and not candidate.strip().startswith("#"):
                item_line = cursor
                break
            cursor += 1
        if item_line is None:
            idx += 1
            continue
        item_text = blanked_lines[item_line - 1]
        if ITEM_RE.match(item_text):
            opener = None
            cursor = item_line
            while cursor <= total:
                seg = blanked_lines[cursor - 1]
                brace = seg.find("{")
                semi = seg.find(";")
                if brace != -1 and (semi == -1 or brace < semi):
                    opener = cursor
                    break
                if semi != -1:
                    break
                cursor += 1
            if opener is not None:
                close = balanced_close(blanked_lines, opener)
                if close is not None:
                    regions.append((attr_line, close))
                    idx = close + 1
                    continue
            regions.append((attr_line, item_line))
            idx = item_line + 1
        else:
            regions.append((attr_line, item_line))
            idx = item_line + 1
    return regions


ITEM_RE = re.compile(
    r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:mod|fn|impl|struct|enum|trait|union|static|const|type|use|extern)\b"
)


def balanced_close(blanked_lines, start_line):
    """Closing line of the braced region opened at/after `start_line`."""
    depth = 0
    started = False
    for idx in range(start_line, len(blanked_lines) + 1):
        for ch in blanked_lines[idx - 1]:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
        if started and depth == 0:
            return idx
    return None


def in_regions(line, regions):
    return any(start <= line <= end for start, end in regions)


def enclosing_fn(blanked_lines, depths, line):
    match = FN_RE.match(blanked_lines[line - 1])
    if match:
        return match.group(1)
    target = depths[line]
    for idx in range(line - 1, 0, -1):
        match = FN_RE.match(blanked_lines[idx - 1])
        if match and depths[idx] < target:
            return match.group(1)
    return "<top>"


SELF_PATH = PurePosixPath(LANE_DIR)
SHARED_PATH = PurePosixPath("crates/shared")


def is_scanned_path(rel):
    """Whether `rel` is inventoried: everything except this crate's own
    directory. Exact `pathlib` identity (the path itself or a parent
    of it), never string-prefix matching, so a same-prefix sibling
    (`scopekit-identity2`) can never hide behind a lost boundary:
    only exact Path equality excludes."""
    path = PurePosixPath(rel)
    return path != SELF_PATH and SELF_PATH not in path.parents


def workspace_members(root):
    """Exact set of workspace member paths (`PurePosixPath`) from the
    root Cargo.toml `[workspace] members` list: the same source cargo
    itself reads, parsed statically so the checker stays
    dependency-free. Glob and non-string entries are skipped (the
    tree uses an explicit list). Missing file or list means no
    members. No filtering by tree: the membership test below is
    exact Path equality, so foreign members can never authorize."""
    try:
        with open(os.path.join(root, "Cargo.toml"), "rb") as handle:
            data = tomllib.load(handle)
    except Exception:  # noqa: BLE001 - absent/unparseable manifest
        return set()
    members = data.get("workspace", {}).get("members", [])
    out = set()
    if isinstance(members, list):
        for entry in members:
            if not isinstance(entry, str) or "*" in entry:
                continue
            out.add(PurePosixPath(entry))
    return out


def is_listed_shared_tree(scanned_dir, members):
    """Whether scanned shared-crate dir `scanned_dir` exactly equals an
    enumerated workspace member. Exact `Path` equality in both
    directions: neither a member that is a string prefix of the
    scanned tree nor a scanned tree that is a string prefix of a
    member authorizes. Anything else is refused by the caller with
    the typed unlisted-tree problem."""
    return PurePosixPath(scanned_dir) in set(members)


def iter_rs_files(root):
    """(files, shared_crates): `.rs` files under src/crates/tests plus
    the sibling shared crates actually encountered (derived from the
    walk, never a hand list)."""
    out = []
    shared = set()
    for top in ("src", "crates", "tests"):
        base = os.path.join(root, top)
        # followlinks: fixture roots symlink unchanged subtrees.
        # `target` dirs are build artifacts (the call-extract tool
        # nests one under crates/devtools/), never source: prune
        # them so generated .rs files cannot enter the inventory.
        for dirpath, dirnames, filenames in os.walk(base, followlinks=True):
            dirnames[:] = [d for d in dirnames if d != "target"]
            for name in filenames:
                if not name.endswith(".rs"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, name), root)
                if not is_scanned_path(rel):
                    continue
                path = PurePosixPath(rel)
                if SHARED_PATH in path.parents and len(path.parts) > 3:
                    shared.add(path.parts[2])
                out.append(rel)
    out.sort()
    return out, sorted(shared)


class _UseParseError(Exception):
    pass


def _tokenize_use_tree(segment):
    """Tokens of one use item's tree: (kind, text) with kind in ident,
    colon2, lbrace, rbrace, comma, star, as, other. `r#ident` idents
    are unprefixed; anything else is `other` and fails the parse."""
    tokens = []
    i, n = 0, len(segment)
    while i < n:
        c = segment[i]
        if c.isspace():
            i += 1
        elif c == ":" and i + 1 < n and segment[i + 1] == ":":
            tokens.append(("colon2", "::"))
            i += 2
        elif c == "{":
            tokens.append(("lbrace", "{"))
            i += 1
        elif c == "}":
            tokens.append(("rbrace", "}"))
            i += 1
        elif c == ",":
            tokens.append(("comma", ","))
            i += 1
        elif c == "*":
            tokens.append(("star", "*"))
            i += 1
        elif c == "_" or c.isalpha():
            j = i
            while j < n and (segment[j].isalnum() or segment[j] == "_"):
                j += 1
            word = segment[i:j]
            if word == "r" and j < n and segment[j] == "#":
                k = j + 1
                while k < n and (segment[k].isalnum() or segment[k] == "_"):
                    k += 1
                word = segment[j + 1 : k] or word
                j = k
            tokens.append(("as", word) if word == "as" else ("ident", word))
            i = j
        else:
            tokens.append(("other", c))
            i += 1
    return tokens


def _expand_use_tree(tokens):
    """Expand one tokenized use tree into (items, modules).

    items: [(full_path_tuple, local)] for plain and renamed
    imports (`as _` binds nothing). modules: [(full_path_tuple, local)]
    for `self` bindings (the module itself under a name). A star
    token anywhere raises `_UseParseError`: stars never reach the
    parser (the resolver intercepts star trees first and refuses
    unless the file is allowlisted), so the grammar has no glob
    branch. Anything else unparseable raises too; the caller
    refuses libc-rooted failures.
    """
    items = []
    modules = []
    pos = [0]

    def peek():
        return tokens[pos[0]][0] if pos[0] < len(tokens) else None

    def next_token():
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def parse_path():
        if peek() != "ident":
            raise _UseParseError("expected path")
        segs = [next_token()[1]]
        while peek() == "colon2":
            ahead = tokens[pos[0] + 1][0] if pos[0] + 1 < len(tokens) else None
            if ahead != "ident":
                break  # `::{` / `::*` belong to the caller
            next_token()
            segs.append(next_token()[1])
        return segs

    def parse_branch(base):
        if peek() == "lbrace":
            # Root group `{a::b, ...}`: branches are full paths.
            next_token()
            parse_group(base)
            if peek() != "rbrace":
                raise _UseParseError("expected }")
            next_token()
            return
        path = parse_path()
        full = tuple(base + path)
        if peek() == "colon2":
            next_token()
            if peek() == "lbrace":
                next_token()
                parse_group(list(full))
                if peek() != "rbrace":
                    raise _UseParseError("expected }")
                next_token()
            else:
                raise _UseParseError("expected { after ::")
        elif peek() == "as":
            next_token()
            if peek() != "ident":
                raise _UseParseError("expected name after as")
            local = next_token()[1]
            if local == "_":
                return  # anonymous import binds nothing
            if len(full) > 1 and full[-1] == "self":
                modules.append((full[:-1], local))
            else:
                items.append((full, local))
        else:
            if len(full) > 1 and full[-1] == "self":
                modules.append((full[:-1], full[-2]))
            elif full == ("self",):
                raise _UseParseError("bare `use self`")
            else:
                items.append((full, full[-1]))

    def parse_group(base):
        if peek() == "rbrace":
            raise _UseParseError("empty group")
        while True:
            parse_branch(base)
            if peek() == "comma":
                next_token()
                if peek() == "rbrace":
                    return
                continue
            if peek() == "rbrace":
                return
            raise _UseParseError("expected , or }")

    if peek() == "colon2":
        next_token()
    parse_branch([])
    if pos[0] != len(tokens):
        raise _UseParseError("trailing tokens")
    return items, modules


def _collect_item(blanked_text, start):
    """The item text from keyword start through its `;` at brace depth
    zero; None when the file ends first (malformed)."""
    depth = 0
    i, n = start, len(blanked_text)
    while i < n:
        c = blanked_text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == ";" and depth == 0:
            return blanked_text[start:i]
        i += 1
    return None


def _mentions_libc(text):
    return re.search(r"\blibc\b", text) is not None


def _mentions_conversion(text):
    return re.search(r"\b(?:major|minor|makedev)\b", text) is not None


def _is_star_item(tree):
    """Whether a use-tree text is a glob import: it holds a `*` and
    no quote character. Quote characters are grammatically
    impossible in a real use tree (paths, idents, `::`, braces,
    `*`, `as`, `self`/`super`/`crate` only), so their presence
    proves misread prose — e.g. raw-string contents the blanker
    cannot see. No tokenizer: identifier spelling (Unicode,
    `$crate`, raw) is irrelevant to the `*`."""
    return "*" in tree and '"' not in tree and "'" not in tree


def resolve_libc_imports(blanked_text, allowed_star_items=None):
    """(bindings, module_aliases, libc_shadowed, refusals, spans, import_records).

    bindings: local item name -> canonical conversion name for
    `major`/`minor`/`makedev` imported from `libc` (single, grouped,
    nested, multi-line; renames). module_aliases: local names bound
    to the `libc` module itself (`use libc as c`, `use
    libc::{self as c}`, `extern crate libc as c`). refusals:
    [(line, flavor, text)] for `libc`-rooted trees that do not fully
    parse, for unparseable trees mentioning a conversion name, for
    any rebinding of the local name `libc` itself (that would
    silently reroute the canonical spelling), for ANY use tree
    holding a `*` (flavor `unresolved glob import`), and for star
    trees an allowlisted file does not pin (flavor `stale glob
    allowlist`). Flavors are `unresolved libc import`, `unresolved
    conversion import`, `unresolved glob import`, or `stale glob
    allowlist`.
    Glob spellings are never parsed: the star rule is lexical — a
    `*` in the tree text with no quote character (see
    `_is_star_item`) is a glob in every spelling (`::*`, `::{*}`,
    `::{self, *}`, nested, Unicode, `$crate`), with no tokenizer
    involved. `allowed_star_items` is None for non-allowlisted
    files (every star refuses); for allowlisted files it is the
    tuple of exact vetted use-statement texts, matched as a
    multiset — a star tree naming a conversion refuses absolutely
    (its explicit import's backstop must never be skipped), any
    other star text refuses as stale unless pinned, and pinned
    texts are skipped entirely (no refusal, no bindings).
    import_records: [(line, kind)] with one record per conversion
    name bound by an import item, on the item's first line. A
    conversion imported here may be re-exported (`pub use
    libc::major as decode_major`) or passed as a value (`let f =
    major`) where no call shape names it, so the import itself is a
    backstop record, never silent: `import-<name>` for libc-rooted
    targets, `suspect-<name>` for module-relative or
    unknown/external targets (either may re-export libc and the
    file alone cannot disprove it). If the file rebinds `libc`
    anywhere, libc-rooted imports route to `suspect-<name>` too:
    resolution order is unknowable lexically, so the conservative
    union wins.
    File-wide union by design (see the module docstring): a fn-local
    import applies to the whole file, over-approximating toward a
    human-vetted row rather than a miss. Module-relative imports
    (`self`/`super`/`crate`) of a target name bind conservatively
    for the same reason.
    """
    bindings = {}
    module_aliases = set()
    refusals = []
    shadowed = False
    spans = []
    raw_imports = []  # (line, conversion, libc_rooted)
    remaining = Counter(allowed_star_items) if allowed_star_items is not None else None

    def note_refusal(offset, text, flavor="unresolved libc import"):
        line = blanked_text.count("\n", 0, offset) + 1
        first = text.split("\n", 1)[0].strip()[:120]
        refusals.append((line, flavor, first))

    def note_conversion_refusal(offset, text):
        note_refusal(offset, text, flavor="unresolved conversion import")

    def bind_item(full, local):
        if full[0] == "libc" and full[-1] in LIBC_CONVERSIONS:
            bindings.setdefault(local, full[-1])
        elif full[0] in ("self", "super", "crate") and full[-1] in LIBC_CONVERSIONS:
            bindings.setdefault(local, full[-1])

    def note_import(line, full, local):
        if full[-1] in LIBC_CONVERSIONS:
            conversion = full[-1]
        elif local in LIBC_CONVERSIONS:
            conversion = local
        else:
            return
        raw_imports.append((line, conversion, full[0] == "libc"))

    for match in USE_RE.finditer(blanked_text):
        if re.match(r"\s*<", blanked_text[match.end() :]):
            continue  # precise-capture binder (`impl Trait + use<'a>`).
        item = _collect_item(blanked_text, match.start())
        if item is None:
            first_line = blanked_text[match.start() :].split("\n", 1)[0]
            if _mentions_libc(first_line):
                note_refusal(match.start(), blanked_text[match.start() :])
            elif _mentions_conversion(first_line):
                note_conversion_refusal(match.start(), blanked_text[match.start() :])
            continue
        spans.append((match.start(), match.start() + len(item)))
        line = blanked_text.count("\n", 0, match.start()) + 1
        tree = item[len("use") :]
        if _is_star_item(tree):
            # Lexical star rule (no tokenizer): a `*` is a glob in
            # every spelling. A tree naming a conversion refuses
            # absolutely (never skipped); otherwise refuse unless
            # the exact text is pinned for this file.
            if _mentions_conversion(tree):
                note_conversion_refusal(match.start(), item)
                continue
            if remaining is not None and remaining[item] > 0:
                remaining[item] -= 1
                continue
            first = item.split("\n", 1)[0].strip()[:120]
            if remaining is None:
                refusals.append(
                    (
                        line,
                        "unresolved glob import",
                        f"{first}  // glob imports are not resolved; "
                        "allowlist the file or remove the glob",
                    )
                )
            else:
                refusals.append(
                    (
                        line,
                        "stale glob allowlist",
                        f"{first}  // star item not in the vetted pins; "
                        "re-vet the file",
                    )
                )
            continue
        try:
            items, modules = _expand_use_tree(_tokenize_use_tree(tree))
        except _UseParseError:
            if _mentions_libc(tree):
                note_refusal(match.start(), item)
            elif _mentions_conversion(tree):
                note_conversion_refusal(match.start(), item)
            continue
        for full, local in items:
            bind_item(full, local)
            note_import(line, full, local)
            if full == ("libc",) and local != "libc":
                # `use libc as c`: the whole module renamed.
                module_aliases.add(local)
            if local == "libc" and full != ("libc",):
                shadowed = True
                note_refusal(match.start(), item + "  // local `libc` rebound")
        for full, local in modules:
            if full == ("libc",) and local != "libc":
                module_aliases.add(local)
            elif full != ("libc",) and local == "libc":
                shadowed = True
                note_refusal(match.start(), item + "  // local `libc` rebound")

    for match in EXTERN_CRATE_RE.finditer(blanked_text):
        item = _collect_item(blanked_text, match.start())
        if item is None:
            rest = blanked_text[match.start() :]
            if _mentions_libc(rest):
                note_refusal(match.start(), rest)
            elif _mentions_conversion(rest):
                note_conversion_refusal(match.start(), rest)
            continue
        spans.append((match.start(), match.start() + len(item)))
        parsed = re.match(
            r"\s*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\s*"
            r"(?:as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*$",
            item,
        )
        if parsed is None:
            if _mentions_libc(item):
                note_refusal(match.start(), item)
            elif _mentions_conversion(item):
                note_conversion_refusal(match.start(), item)
            continue
        line = blanked_text.count("\n", 0, match.start()) + 1
        if parsed.group(1) == "libc":
            if parsed.group(2) and parsed.group(2) != "libc":
                module_aliases.add(parsed.group(2))
        elif (parsed.group(2) or "") == "libc":
            shadowed = True
            note_refusal(match.start(), item + "  // local `libc` rebound")
        renamed = parsed.group(2)
        if renamed in LIBC_CONVERSIONS:
            raw_imports.append((line, renamed, parsed.group(1) == "libc"))

    import_records = [
        (line, f"import-{conversion}" if libc_rooted and not shadowed else f"suspect-{conversion}")
        for line, conversion, libc_rooted in raw_imports
    ]
    return bindings, module_aliases, shadowed, refusals, spans, import_records


# No leading-boundary guard here on purpose: mid-identifier matches
# (`xmajor(`) reach routing with their offset, where the boundary
# check lives next to the method/definition checks (one place,
# pinned by the lookalike tests). A guard here would be unkillable.
CALL_NAME_RE = re.compile(r"(major|minor|makedev)\s*\(")
FN_DEF_SUFFIX_RE = re.compile(r"\bfn\s+$")
# Qualified occurrences, call or value use: `X :: name` with any
# same-line whitespace (comments are blanked to spaces by match
# time). Rooted `::name` needs the lookbehind (no word char or colon
# before the `::`) and must not be a call (calls route through the
# cross-line-aware call shapes, which know the previous line).
QUALIFIED_NAME_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*::\s*(major|minor|makedev)\b")
ROOTED_NAME_RE = re.compile(r"(?<![\w:])::\s*(major|minor|makedev)\b(?!\s*\()")
# Parenthesized callees `(name)(`, any single-line paren nesting and
# spacing: matched on the whitespace-stripped line. The open paren
# immediately before the name is its own boundary (`(xmajor)(`
# cannot match). A qualified callee (`(X::name)(`) never matches
# here; the qualified occurrence inside routes it.
PAREN_CALL_RE = re.compile(r"\((major|minor|makedev)\)+\(")
CONVERSION_NAME_RE = re.compile(r"\b(major|minor|makedev)\b")
PAREN_CALLEE_AFTER_RE = re.compile(r"\s*\)+\s*\(")
# Raw spellings of tracked conversion names. `r#` breaks the `\b`
# anchors every matcher relies on (`libc::r#major` matches nothing,
# and `r#major(` routes by accident), so any code-position
# occurrence refuses (the use-tree tokenizer already normalizes
# `r#`, so import lines never reach this test).
RAW_IDENT_RE = re.compile(r"\br#(?:major|minor|makedev)\b")
# A conversion name at end of line is a call shape iff the next
# line opens a paren (`name` newline `(args)`); otherwise it is a
# value occurrence (owned by the value scan for bound locals).
EOL_NAME_RE = re.compile(r"\b(major|minor|makedev)\s*$")
IDENT_TAIL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)$")
FN_NAME_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")


def _prev_line(matchable, idx):
    """The previous matchable line's rstripped text, or "" on line 1."""
    if idx < 2:
        return ""
    return matchable[idx - 2].rstrip()


def _tail_ident(text):
    """The identifier ending `text`, or None."""
    match = IDENT_TAIL_RE.search(text)
    return match.group(1) if match else None


def _call_shapes(matchable, idx, extra_names):
    """`(name, start, paren)` per conversion call shape on line `idx`.

    Same-line `X::name(` shapes are EXCLUDED (the qualified loop owns
    them), except rooted-in-parens ones (`(::name(`), which the
    qualified loop cannot see for lack of an ident; a head that is
    bare `::` is a cross-line path or a rooted call and IS yielded
    for qualifier routing downstream. `extra_names` are renamed
    bound locals (`use libc::major as m`): their bare, paren and
    end-of-line call shapes yield too, while any qualified one is
    skipped outright (a qualified renamed local names a different
    path, never the import). `start` is the name offset in the
    blanked line, None for parenthesized callees (never a method or
    definition). No method/definition/boundary filtering here:
    routing owns every filter in one place, so any filter here would
    be unkillable.
    """
    blank = matchable[idx - 1]
    found = []
    for match in CALL_NAME_RE.finditer(blank):
        tail = blank[: match.start(1)].rstrip()
        if tail.endswith("::") and tail != "::" and _tail_ident(tail[:-2].rstrip()) is not None:
            continue  # same-line qualified; the qualified loop owns it
        found.append((match.group(1), match.start(1), False))
    for local in extra_names:
        for match in re.finditer(rf"{re.escape(local)}\s*\(", blank):
            tail = blank[: match.start()].rstrip()
            if tail.endswith("::"):
                continue  # qualified renamed: a different path, out of universe
            found.append((local, match.start(), False))
    nospace = re.sub(r"\s+", "", blank)
    for match in PAREN_CALL_RE.finditer(nospace):
        found.append((match.group(1), None, True))
    for local in extra_names:
        for match in re.finditer(rf"\({re.escape(local)}\)+\(", nospace):
            found.append((local, None, True))
    eol = EOL_NAME_RE.search(blank)
    if eol and _next_opens_paren(matchable, idx):
        found.append((eol.group(1), eol.start(1), False))
    for local in extra_names:
        eol_local = re.search(rf"\b{re.escape(local)}\s*$", blank)
        if eol_local and _next_opens_paren(matchable, idx):
            found.append((local, eol_local.start(), False))
    return found


def _route_qualified(name, qualifier, module_aliases, libc_shadowed):
    """Record kind for an `X::name` occurrence (call or value use),
    or None when the static token patterns own it. `qualifier` None
    means rooted (`::name`) or qualifier-less across a line break:
    unprovable, so suspect. A `libc` qualifier the file rebinds is
    suspect too: `libc::` no longer means libc there."""
    if qualifier in module_aliases:
        return f"alias-{name}"
    if qualifier == "libc" and not libc_shadowed:
        return None  # static token patterns own the canonical shape
    return f"suspect-{name}"


def _route_cross(name, cross, module_aliases, libc_shadowed):
    """Record kind for a cross-line path or rooted call: like
    `_route_qualified`, except a `libc` qualifier records the
    canonical kind (the static patterns cannot see across lines)."""
    if cross == "libc" and not libc_shadowed:
        return f"libc-{name}"
    return _route_qualified(name, cross, module_aliases, libc_shadowed)


def _conversion_is_bare(blanked_text, match):
    """Whether a conversion-name match is bare: not qualified (`::`,
    with any whitespace between the colons and the name), not a
    method/field read (a single `.`; `..` is a range operator, not
    a field), and not a raw identifier (`r#`). Qualified
    occurrences route independently of imports, so only a bare
    token can resolve through a glob."""
    before = blanked_text[max(0, match.start() - 8) : match.start()].rstrip()
    if before.endswith("::") or before.endswith("r#"):
        return False
    if before.endswith(".") and not before.endswith(".."):
        return False
    return True


def _bare_conversion_token(blanked_text):
    """(line, text) of the first bare conversion token, else None.

    See `_conversion_is_bare`. Used to re-verify NOBARE allowlist
    premises.
    """
    for match in CONVERSION_NAME_RE.finditer(blanked_text):
        if not _conversion_is_bare(blanked_text, match):
            continue
        line = blanked_text.count("\n", 0, match.start()) + 1
        text = blanked_text.split("\n")[line - 1].strip()[:120]
        return line, f"bare `{match.group(1)}` breaks the NOBARE premise: {text}"
    return None


def scan_file(root, rel):
    """(records, import_refusals) for one file.

    records: list of (line, symbol, kind, is_test) from the static
    patterns plus import-resolved dynamic libc spellings. Unknown
    shapes are records or refusals, never silent except for the
    documented residuals: a bare conversion call without a binding
    is suspect unless the file defines that name (positive local
    proof: no glob can smuggle a binding, since every glob refuses
    unless its file is allowlisted and vetted); a bound local in
    value position records (the conversion escapes as a value); an
    import binding a conversion name records on its own line (the
    backstop: the import may feed a re-export or a value use no
    call shape names). A raw identifier spelling a tracked
    conversion name refuses (the matchers cannot see through `r#`).
    A NOBARE-allowlisted file whose premise broke (a bare
    conversion token appeared) refuses as stale. import_refusals:
    [(line, message)] for unresolvable imports, stale allowlists,
    and raw idents.
    """
    with open(os.path.join(root, rel), encoding="utf-8") as handle:
        text = handle.read()
    raw_lines = text.split("\n")
    blanked = blank_code(text).split("\n")
    if len(raw_lines) != len(blanked):
        raise ValueError(f"{rel}: blanking changed the line count")
    depths = brace_depths(blanked)
    regions = test_regions(raw_lines, blanked, depths)
    whole_test = bool(TEST_FILE_RE.search(rel))
    joined = "\n".join(blanked)
    allow_entry = GLOB_ALLOWLIST.get(rel)
    if allow_entry is None:
        allow_reason, allowed_star_items = None, None
    else:
        allow_reason, allowed_star_items = allow_entry
    (
        bindings,
        module_aliases,
        libc_shadowed,
        import_refusals,
        spans,
        import_records,
    ) = resolve_libc_imports(joined, allowed_star_items=allowed_star_items)
    defined_fns = set(FN_NAME_RE.findall(joined))
    renamed_locals = sorted(local for local in bindings if local not in LIBC_CONVERSIONS)
    # Import items are declarations, never conversions: blank them so
    # no call pattern matches inside one (a same-line `use x; call()`
    # keeps its call matchable). Import backstop records come from
    # the resolver directly (below), not from line matching. Symbols
    # and texts still come from the unscrubbed lines.
    scrubbed = list(joined)
    for start, end in spans:
        for i in range(start, end):
            if scrubbed[i] != "\n":
                scrubbed[i] = " "
    matchable = "".join(scrubbed).split("\n")
    import_kinds = {}
    for line, kind in import_records:
        import_kinds.setdefault(line, []).append(kind)
    records = []
    stale_refusals = []  # (line, text): broken NOBARE allowlist premises
    raw_refusals = []  # (line, text): raw spellings of tracked conversion names
    if allow_reason is not None and allow_reason.startswith("NOBARE:"):
        stale = _bare_conversion_token(joined)
        if stale is not None:
            stale_refusals.append(stale)
    for idx, (raw, blank) in enumerate(zip(raw_lines, matchable), start=1):
        if RAW_IDENT_RE.search(blank):
            # Raw identifiers are token-equal to the bare names but
            # invisible to every matcher (`r#` breaks `\b` paths and
            # the call walk-backs); refuse instead of modeling Rust
            # lexing. Import lines are blanked above (the use-tree
            # tokenizer already normalizes `r#`), so only code
            # positions refuse.
            raw_refusals.append((idx, blank.strip()[:120]))
        if not blank.strip() and idx not in import_kinds:
            continue
        # Collect the line's kinds first: `enclosing_fn` scans back to
        # the enclosing `fn`, so computing it per line is quadratic on
        # large files. It runs only for lines that emit a record (the
        # symbol is a pure function of the line, so skipping the
        # computation for record-less lines changes no record).
        kinds = []
        for label, regex in PATTERNS:
            if libc_shadowed and label in ("libc-major", "libc-minor", "libc-makedev"):
                continue  # `libc::` no longer means libc here; routed below
            found = regex.search(blank)
            if not found:
                continue
            if label == "kdev-encode-cont" and not ENCODE_CONT_WORDS.search(blank):
                continue
            kinds.append(label)
        # File universe: the beside-port nouns and verbs, on the same
        # scrubbed line (imports stay blanked: a use line never
        # records). Scoped spellings match only in their listed files.
        for label, regex, paths in FILE_PATTERNS:
            if paths is not None and not any(fnmatch.fnmatch(rel, pat) for pat in paths):
                continue
            if regex.search(blank):
                kinds.append(label)
        # Qualified occurrences, call or value use (same line).
        for qmatch in QUALIFIED_NAME_RE.finditer(blank):
            kind = _route_qualified(
                qmatch.group(2), qmatch.group(1), module_aliases, libc_shadowed
            )
            if kind is not None:
                kinds.append(kind)
        # Rooted value uses (`::name`, not a call): a line-start one
        # may continue the previous line (`qualifier` newline
        # `::name`), which parses as qualified.
        for rmatch in ROOTED_NAME_RE.finditer(blank):
            head = blank[: rmatch.start()].strip()
            if not head:
                cross = _tail_ident(_prev_line(matchable, idx))
                kinds.append(
                    _route_cross(rmatch.group(1), cross, module_aliases, libc_shadowed)
                )
                continue
            kinds.append(f"suspect-{rmatch.group(1)}")
        # Call shapes: `name(`, cross-line paths, parenthesized
        # callees. One record per (line, kind): same-line repeats
        # collapse downstream, and the row anchors the line for the
        # switch.
        prev = _prev_line(matchable, idx)
        for name, start, paren in _call_shapes(matchable, idx, renamed_locals):
            if paren:
                # Never a method or definition; route by provenance.
                kind = _route_bare(name, bindings, defined_fns)
                if kind is not None:
                    kinds.append(kind)
                continue
            before = blank[:start]
            if start > 0 and (before[-1].isalnum() or before[-1] == "_"):
                continue  # mid-identifier (`xmajor(`); not this name
            renamed = name in bindings and name not in LIBC_CONVERSIONS
            tail = before.rstrip()
            bare_head = tail.strip()
            if tail.endswith("::") and bare_head != "::":
                if not renamed and _tail_ident(tail[:-2].rstrip()) is None:
                    kinds.append(f"suspect-{name}")  # rooted in parens
                continue  # same-line qualified; the qualified loop owns it
            if bare_head == "::" or (not bare_head and prev.endswith("::")):
                if renamed:
                    continue  # qualified renamed: a different path, out of universe
                # Cross-line path or rooted call: the qualifier is the
                # previous line's tail identifier, if any.
                if bare_head == "::":
                    cross = _tail_ident(prev)
                else:
                    cross = _tail_ident(prev[:-2].rstrip())
                kinds.append(_route_cross(name, cross, module_aliases, libc_shadowed))
                continue
            if tail.endswith(".") and not tail.endswith(".."):
                continue  # method call (`x.major(`); never the free fn
            if not tail and prev.endswith(".") and not prev.endswith(".."):
                continue  # cross-line method call (`x.` newline `major(`)
            if FN_DEF_SUFFIX_RE.search(before):
                continue  # the definition itself, not a call
            kind = _route_bare(name, bindings, defined_fns)
            if kind is not None:
                kinds.append(kind)
        # Cross-line qualified values (`qualifier::` newline `name`):
        # the name line carries no `::`, so neither the qualified loop
        # nor the call shapes see the path. Renamed locals never route
        # here (a qualified renamed local names a different path).
        if prev.endswith("::"):
            for vmatch in CONVERSION_NAME_RE.finditer(blank):
                before = blank[: vmatch.start()]
                after = blank[vmatch.end() :]
                if before.strip():
                    continue  # not at line head; other loops own it
                if re.match(r"\s*\(", after):
                    continue  # call position; the call shapes own it
                if FN_DEF_SUFFIX_RE.search(before):
                    continue  # the definition itself
                if not after.strip() and _next_opens_paren(matchable, idx):
                    continue  # call across the line break; routed above
                cross = _tail_ident(prev[:-2].rstrip())
                kinds.append(_route_cross(vmatch.group(1), cross, module_aliases, libc_shadowed))
        # Value uses of bound locals: the conversion escapes as a
        # value (`let f = major;`), not a call. Shadowing is not
        # modeled (a `let major = ...` rebinding still records):
        # over-approximation toward a vetted row, never a miss.
        if bindings:
            for local in sorted(bindings):
                for vmatch in re.finditer(rf"\b{re.escape(local)}\b", blank):
                    before = blank[: vmatch.start()]
                    after = blank[vmatch.end() :]
                    tail = before.rstrip()
                    if tail.endswith("::"):
                        continue  # qualified; the qualified loop owns it
                    if tail.endswith(".") and not tail.endswith(".."):
                        continue  # method or field read; never the import
                    if re.match(r"\s*\(", after):
                        continue  # call position; the call shapes own it
                    if tail.endswith("(") and PAREN_CALLEE_AFTER_RE.match(after):
                        continue  # parenthesized callee; the call shapes own it
                    if FN_DEF_SUFFIX_RE.search(before):
                        continue  # the definition itself
                    if not tail:
                        if prev.endswith("::"):
                            continue  # cross-line qualified; routed above
                        if prev.endswith(".") and not prev.endswith(".."):
                            continue  # cross-line method or field read
                    if not after.strip() and _next_opens_paren(matchable, idx):
                        continue  # call across the line break; routed above
                    kinds.append(f"value-{bindings[local]}")
                    break
        kinds.extend(import_kinds.get(idx, []))
        if not kinds:
            continue
        is_test = whole_test or in_regions(idx, regions)
        symbol = enclosing_fn(blanked, depths, idx)
        for kind in kinds:
            records.append((idx, symbol, kind, is_test))
    refusals = [
        (line, f"{flavor}: {rel}:{line}: {text}") for line, flavor, text in import_refusals
    ]
    refusals.extend(
        (line, f"stale glob allowlist: {rel}:{line}: {text}") for line, text in stale_refusals
    )
    refusals.extend(
        (line, f"unresolved raw identifier: {rel}:{line}: {text}")
        for line, text in raw_refusals
    )
    return records, refusals


def _route_bare(name, bindings, defined_fns):
    """kind (or None) for a bare `name(` call shape: through the
    import when bound; silent when the file defines that name
    (positive local proof: an import cannot bind the same name or
    the file would not compile, and no glob can smuggle a binding
    (every glob refuses unless its file is allowlisted and vetted,
    so the definition must be the callee); suspect otherwise (no
    provenance — the file alone cannot prove it is not libc's)."""
    if name in bindings:
        return f"bare-{bindings[name]}"
    if name in defined_fns:
        return None
    return f"suspect-{name}"


def _next_opens_paren(matchable, idx):
    """Whether the next line opens a paren (a name at end of line
    calls across the break)."""
    return idx < len(matchable) and matchable[idx].lstrip().startswith("(")


def split_row(text):
    cells = []
    escaped = False
    chars = []
    for char in text:
        if escaped:
            chars.append(char)
            escaped = False
        elif char == "\\":
            chars.append(char)
            escaped = True
        elif char == "|":
            cells.append("".join(chars).replace("\\|", "|").strip())
            chars = []
        else:
            chars.append(char)
    cells.append("".join(chars).replace("\\|", "|").strip())
    if cells and cells[0] == "":
        cells.pop(0)
    if cells and cells[-1] == "":
        cells.pop()
    return cells


def parse_callers(text):
    """(site_rows, blanket_rows, file_site_rows, file_blanket_rows, problems).
    Site row: (lineno, path, line, symbol, kind, target, disposition, notes).
    Blanket: (lineno, glob, reason)."""
    site_rows = []
    blanket_rows = []
    file_site_rows = []
    file_blanket_rows = []
    problems = []
    section = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("## "):
            section = stripped[3:].strip()
            continue
        if not stripped.startswith("|"):
            continue
        if section not in (
            "Site inventory",
            "Test blankets",
            FILE_SITE_SECTION,
            FILE_BLANKET_SECTION,
        ):
            problems.append(f"line {lineno}: table row outside the inventory sections")
            continue
        cells = split_row(stripped)
        # Structural rows (header/separator) carry no backticks and no
        # disposition word; anything else must parse strictly in its
        # section, so a misplaced row fails instead of being skipped.
        structural = "`" not in stripped and not any(
            DISP_RE.match(cell) or re.match(r"^TEST\b", cell.strip()) for cell in cells
        )
        if section in ("Site inventory", FILE_SITE_SECTION):
            if structural:
                continue
            if len(cells) != 6:
                problems.append(f"line {lineno}: site row must have 6 cells")
                continue
            if not any(DISP_RE.match(cell) for cell in cells):
                problems.append(f"line {lineno}: site row needs a disposition")
                continue
            markers = MARKER_RE.findall(cells[0])
            if len(markers) != 1:
                problems.append(f"line {lineno}: site row needs exactly one `path:line` marker")
                continue
            symbol = cells[1].strip()
            if not (symbol.startswith("`") and symbol.endswith("`")):
                problems.append(f"line {lineno}: symbol cell must be backticked")
                continue
            kind = cells[2].strip().strip("`")
            if not kind.startswith("exact:"):
                problems.append(f"line {lineno}: kind cell must be `exact:<label>`")
                continue
            row = (
                lineno, markers[0][0], int(markers[0][1]), symbol.strip("`"),
                kind, cells[3].strip(), cells[4].strip(), cells[5]
            )
            if section == "Site inventory":
                site_rows.append(row)
            else:
                file_site_rows.append(row)
        else:
            if structural:
                continue
            if len(cells) not in (2, 3):
                problems.append(f"line {lineno}: blanket row must have 2-3 cells")
                continue
            if len(cells) < 2 or not re.match(r"^TEST\b", cells[1].strip()):
                problems.append(f"line {lineno}: blanket row needs a TEST disposition")
                continue
            glob = cells[0].strip()
            if not (glob.startswith("`") and glob.endswith("`")):
                problems.append(f"line {lineno}: blanket glob must be backticked")
                continue
            row = (lineno, glob.strip("`"), cells[1].strip())
            if section == "Test blankets":
                blanket_rows.append(row)
            else:
                file_blanket_rows.append(row)
    return site_rows, blanket_rows, file_site_rows, file_blanket_rows, problems


def crate_api(root):
    """`dev::Name` / `file::Name` / `file::sub::Name` items exported by
    this crate (parsed `pub` items, including type aliases and traits)."""
    api = set()
    src = os.path.join(root, CRATE_SRC)
    item_re = re.compile(
        r"pub\s+(?:struct|enum|fn|const|type|trait)\s+([A-Za-z_][A-Za-z0-9_]*)"
    )
    for name in sorted(os.listdir(src)):
        path = os.path.join(src, name)
        if name.endswith(".rs") and name != "lib.rs" and os.path.isfile(path):
            module = name[:-3]
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            for match in item_re.finditer(text):
                api.add(f"{module}::{match.group(1)}")
        elif os.path.isdir(path) and name != "target":
            for sub in sorted(os.listdir(path)):
                if not sub.endswith(".rs") or sub == "mod.rs":
                    continue
                with open(os.path.join(path, sub), encoding="utf-8") as handle:
                    text = handle.read()
                for match in item_re.finditer(text):
                    api.add(f"{name}::{sub[:-3]}::{match.group(1)}")
    # Re-exported root names resolve to their module items; record both.
    with open(os.path.join(src, "lib.rs"), encoding="utf-8") as handle:
        lib = handle.read()
    for match in re.finditer(r"pub\s+use\s+([a-z_]+)::(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)", lib):
        module, names = match.group(1), match.group(2)
        for piece in names.strip("{}").split(","):
            piece = piece.strip()
            if piece:
                api.add(f"{module}::{piece}")
    file_mod = os.path.join(src, "file", "mod.rs")
    if os.path.isfile(file_mod):
        with open(file_mod, encoding="utf-8") as handle:
            mod_text = handle.read()
        for match in re.finditer(
            r"pub\s+use\s+([a-z_]+)::(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)", mod_text
        ):
            module, names = match.group(1), match.group(2)
            for piece in names.strip("{}").split(","):
                piece = piece.strip()
                if piece:
                    api.add(f"file::{piece}")
    return api


TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F_]+|\d[\d_]*|"
    r"::|->|=>|==|!=|<=|>=|&&|\|\||<<|>>|[{}()\[\];,.:=+\-*/%&|^!<>?@#$~\\]"
)
RAW_STRING_RE = re.compile(r'(?:b?r)(#*)"')
IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_]")


def _quoted_end(text, start, quote):
    """Index just past the closing `quote` of a literal opened at `start`.

    `start` is the index of the opening quote; a backslash escapes the
    next character (so `\\"` and `\\'` never close). Unterminated input
    ends at EOF: the literal then carries the rest, never nothing.
    """
    i = start + 1
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == quote:
            return i + 1
        else:
            i += 1
    return n


def lex_rust(text):
    """Token stream with every literal kept as ONE token of exact bytes.

    Comments (line, nested block) and whitespace are dropped. Ordinary,
    byte and raw (byte) strings, char and byte-char literals are single
    tokens holding their exact source text (escapes, raw hashes and the
    `b`/`r` prefix included), so a one-byte literal drift changes the
    stream. A quote is a char literal only for `'x'` and `'\\...'`
    shapes; otherwise it is a lifetime, which is kept as `'` plus its
    name. Both mirror sides pass through this one function.
    """
    toks = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c.isspace():
            i += 1
        elif c == "/" and nxt == "/":
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif (
            c in "rb"
            and not (i > 0 and IDENT_CHAR_RE.match(text[i - 1]))
            and (raw := RAW_STRING_RE.match(text, i))
        ):
            closer = '"' + "#" * len(raw.group(1))
            end = text.find(closer, raw.end())
            end = n if end == -1 else end + len(closer)
            toks.append(text[i:end])
            i = end
        elif c == '"' or (c == "b" and nxt == '"' and not (i > 0 and IDENT_CHAR_RE.match(text[i - 1]))):
            start = i if c == '"' else i + 1
            end = _quoted_end(text, start, '"')
            toks.append(text[i:end])
            i = end
        elif c == "'" or (c == "b" and nxt == "'" and not (i > 0 and IDENT_CHAR_RE.match(text[i - 1]))):
            q = i if c == "'" else i + 1
            after = text[q + 1] if q + 1 < n else ""
            after2 = text[q + 2] if q + 2 < n else ""
            if after == "\\" or after2 == "'":
                end = _quoted_end(text, q, "'")
                toks.append(text[i:end])
                i = end
            else:
                # Lifetime (or label): `'` plus the identifier.
                toks.append("'")
                i = q + 1
        else:
            m = TOKEN_RE.match(text, i)
            if m:
                toks.append(m.group(0))
                i = m.end()
            else:
                # Any other character (non-ASCII outside literals, `` ` ``)
                # is its own token: never dropped.
                toks.append(c)
                i += 1
    return toks


def normalize_tokens(text):
    """Token stream minus comments/whitespace/visibility (mirror rule).

    Literals keep their exact bytes (see `lex_rust`); visibility
    (`pub`, `pub(...)`) and trailing commas before a closer are dropped. `text` must be the item's RAW
    source, never `blank_code` output (that erases literal contents).
    """
    tokens = lex_rust(text)
    out = []
    i = 0
    while i < len(tokens):
        if tokens[i] != "pub":
            out.append(tokens[i])
            i += 1
            continue
        # Drop `pub` and an optional balanced `( ... )` scope.
        i += 1
        if i < len(tokens) and tokens[i] == "(":
            depth = 0
            while i < len(tokens):
                depth += tokens[i] == "("
                depth -= tokens[i] == ")"
                i += 1
                if depth == 0:
                    break
    # A trailing comma before a closer is a rustfmt rewrap (one line vs
    # one field per line), never a token of meaning; applied to both
    # sides, and never to a comma inside a literal (those are single tokens).
    return [
        token
        for k, token in enumerate(out)
        if not (token == "," and k + 1 < len(out) and out[k + 1] in (")", "]", "}"))
    ]


def extract_item_body(text, scope, name):
    """Balanced body of `fn name` (optionally inside `impl scope`), or None.

    Fails closed (raises) unless exactly one definition matches.
    """
    blanked = blank_code(text)
    fn_start = None
    fn_end = None
    if scope:
        # Methods: find `impl scope { ... fn name ... }` regions. A
        # scope with no `impl` (a `mod` path segment) falls through to
        # the bare search, which must then be unique file-wide.
        candidates = []
        for match in re.finditer(r"\bimpl\s+([A-Za-z_][A-Za-z0-9_]*)", blanked):
            if match.group(1) != scope:
                continue
            open_idx = blanked.find("{", match.end())
            if open_idx == -1:
                continue
            depth = 0
            end = None
            for idx in range(open_idx, len(blanked)):
                if blanked[idx] == "{":
                    depth += 1
                elif blanked[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        end = idx
                        break
            if end is None:
                raise ValueError(f"unbalanced impl {scope}")
            region = blanked[open_idx:end]
            for fn_match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", region):
                if fn_match.group(1) == name:
                    candidates.append((open_idx + fn_match.start(), open_idx + fn_match.end()))
        if candidates:
            if len(candidates) != 1:
                raise ValueError(f"expected 1 {scope}::{name}, found {len(candidates)}")
            fn_start, fn_end = candidates[0]
    if fn_end is None:
        matches = list(re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", blanked))
        hits = [m for m in matches if m.group(1) == name]
        if len(hits) != 1:
            raise ValueError(f"expected 1 fn {name}, found {len(hits)}")
        fn_start, fn_end = hits[0].start(), hits[0].end()
    open_idx = blanked.find("{", fn_end)
    if open_idx == -1:
        raise ValueError(f"no body for {name}")
    close_idx = _balanced_close_offset(blanked, open_idx, name)
    # The RAW source from `fn` through the balanced close: `blanked` has
    # the same length and offsets as `text`, so the offsets carry over,
    # and literal contents stay exact for the mirror comparison.
    return text[fn_start:close_idx + 1]


ITEM_KINDS = ("trait", "impl", "struct", "enum", "const", "static", "type", "union")
BLOCK_KINDS = ("trait", "impl", "struct", "enum", "union")
KIND_PREFIX_RE = re.compile(r"^(trait|impl|struct|enum|const|static|type|union)\s+(.+)$")


def split_item_kind(item):
    """(kind, rest) for a row item spelled `trait X` / `impl A for B` / ..., else None."""
    match = KIND_PREFIX_RE.match(item.strip())
    return (match.group(1), match.group(2).strip()) if match else None


def extract_kind_item(text, kind, spec):
    """RAW source of one non-fn item, or raise ValueError unless exactly one.

    `spec` is the header text after the keyword (`SelfMappingProbe`,
    `ProbeBudget for UnboundedProbeBudget`, `MAX_X: u32`'s name only
    for consts): the declaration must start with `<kind> <spec>` after
    optional visibility, matched on whitespace-normalized blanked text
    followed by a non-identifier character. The item runs through its
    balanced `{...}` (block kinds) or the `;` at depth zero. Contiguous
    attribute lines directly above that are not `cfg`/`allow`/`expect`/
    doc attributes (derives, repr, must_use, non_exhaustive, ...) are
    part of the item, so a dropped `Copy`/`Eq` derive is drift.
    """
    blanked = blank_code(text)
    words = spec.split()
    header = r"\s+".join(re.escape(word) for word in words)
    pattern = re.compile(
        rf"(?m)^[ \t]*(?:pub(?:[ \t]*\([^)]*\))?[ \t]+)?{re.escape(kind)}\s+{header}(?![A-Za-z0-9_])"
    )
    hits = list(pattern.finditer(blanked))
    if len(hits) != 1:
        raise ValueError(f"expected 1 {kind} {spec}, found {len(hits)}")
    start = hits[0].start()
    depth = 0
    end = None
    i = hits[0].end()
    while i < len(blanked):
        ch = blanked[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{":
            if depth == 0 and kind in BLOCK_KINDS:
                end = _balanced_close_offset(blanked, i, spec) + 1
                break
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == ";" and depth == 0:
            end = i + 1
            break
        i += 1
    if end is None:
        raise ValueError(f"unterminated {kind} {spec}")
    # Walk up over directly preceding attribute lines.
    lines = text[:start].split("\n")
    keep = []
    idx = len(lines) - 2  # lines[-1] is the partial line before the keyword
    raw_lines = lines
    blank_lines = blanked[:start].split("\n")
    while idx >= 0:
        stripped = blank_lines[idx].strip()
        if stripped.startswith("#[") or stripped.startswith("#!["):
            attr = stripped
            if re.match(r"#!?\[\s*(cfg|allow|expect|doc)\b", attr):
                idx -= 1
                continue
            keep.append(raw_lines[idx])
            idx -= 1
            continue
        if stripped == "":
            # A comment/doc line blanks to empty; a blank line ends the block
            # only when the raw line is truly empty.
            if raw_lines[idx].strip() == "":
                break
            idx -= 1
            continue
        break
    attrs = "\n".join(reversed(keep))
    return (attrs + "\n" if attrs else "") + text[start:end]


def apply_renames(tokens, renames):
    """Replace declared token sequences in `tokens` (the copy side only).

    `renames` is a list of `from=to` strings; each side is lexed with
    `lex_rust`. Applied left to right, longest match first at each
    position, so a declared type-carrier swap (`MapsFileKey=ObjectKey`)
    is explicit in the row instead of hidden in the comparison.
    """
    rules = []
    for rule in renames:
        left, _, right = rule.partition("=")
        rules.append((lex_rust(left), lex_rust(right)))
    rules.sort(key=lambda pair: -len(pair[0]))
    out = []
    i = 0
    while i < len(tokens):
        for left, right in rules:
            if left and tokens[i:i + len(left)] == left:
                out.extend(right)
                i += len(left)
                break
        else:
            out.append(tokens[i])
            i += 1
    return out


def _balanced_close_offset(blanked, open_idx, name):
    depth = 0
    for idx in range(open_idx, len(blanked)):
        if blanked[idx] == "{":
            depth += 1
        elif blanked[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"unbalanced body for {name}")


def item_body_lines(text, scope, name):
    """(open_line, close_line) of the body of `fn name`, 1-based.

    `open_line` is the line holding the body `{`; the body occupies
    `(open_line, close_line]`. Fails closed (raises) unless exactly one
    definition matches, like `extract_item_body`.
    """
    blanked = blank_code(text)
    fn_end = None
    if scope:
        candidates = []
        for match in re.finditer(r"\bimpl\s+([A-Za-z_][A-Za-z0-9_]*)", blanked):
            if match.group(1) != scope:
                continue
            open_idx = blanked.find("{", match.end())
            if open_idx == -1:
                continue
            end = _balanced_close_offset(blanked, open_idx, scope)
            region = blanked[open_idx:end]
            for fn_match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", region):
                if fn_match.group(1) == name:
                    candidates.append(open_idx + fn_match.end())
        if candidates:
            if len(candidates) != 1:
                raise ValueError(f"expected 1 {scope}::{name}, found {len(candidates)}")
            fn_end = candidates[0]
    if fn_end is None:
        matches = list(re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", blanked))
        hits = [m for m in matches if m.group(1) == name]
        if len(hits) != 1:
            raise ValueError(f"expected 1 fn {name}, found {len(hits)}")
        fn_end = hits[0].end()
    open_idx = blanked.find("{", fn_end)
    if open_idx == -1:
        raise ValueError(f"no body for {name}")
    close_idx = _balanced_close_offset(blanked, open_idx, name)
    open_line = blanked.count("\n", 0, open_idx) + 1
    close_line = blanked.count("\n", 0, close_idx) + 1
    return (open_line, close_line)


def check_mirrors(root, site_rows):
    """MIRRORS.toml rows vs PORTED definition rows, both ways, plus copies."""
    problems = []
    path = os.path.join(root, MIRRORS)
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except Exception as error:  # noqa: BLE001 - reported, never raised
        return [f"{MIRRORS}: cannot parse TOML: {error}"]
    if set(data) != {"schema", "crate", "mirrors"}:
        problems.append(f"{MIRRORS}: top-level keys must be exactly schema/crate/mirrors")
    if data.get("schema") != 1:
        problems.append(f"{MIRRORS}: schema must be 1")
    if data.get("crate") != "scopekit-identity":
        problems.append(f"{MIRRORS}: crate must be scopekit-identity")
    rows = data.get("mirrors", [])
    if not isinstance(rows, list):
        return problems + [f"{MIRRORS}: mirrors must be a list"]
    allowed = {"old_file", "item", "copy_file", "copy_item", "live", "deltas", "rename", "state"}
    # PORTED definition rows: recompute declarations like mirror-check.
    ported = set()
    for lineno, rel, line, _, kind, _, disp, _ in site_rows:
        if not disp.startswith(("PORTED", "SHAPE")):
            continue
        wanted = kind[len("exact:"):]
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as handle:
                text = handle.read()
        except FileNotFoundError:
            problems.append(f"CALLERS.md line {lineno}: old file missing: {rel}")
            continue
        found = declaration_at(text, line)
        if found is None:
            continue  # use-site marker, not a definition
        _, _, path_found = found
        if "-" in wanted or "_" not in wanted and not wanted.isidentifier():
            ported.add((rel, path_found))
        elif path_found.split("::")[-1] == wanted:
            ported.add((rel, path_found))
        else:
            problems.append(
                f"CALLERS.md line {lineno}: kind exact:{wanted} names no item "
                f"at {rel}:{line} (found {path_found})"
            )
    mirrored = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) - allowed:
            problems.append(f"{MIRRORS}: row keys must be a subset of {sorted(allowed)}: {row!r}")
            continue
        old_file = row.get("old_file")
        item = row.get("item")
        if (old_file, item) in mirrored:
            problems.append(f"{MIRRORS}: duplicate row for {old_file}::{item}")
            continue
        state = row.get("state")
        live = row.get("live", False)
        if state not in ("mirrored", "switched"):
            problems.append(f"{MIRRORS}: row {item}: state must be mirrored/switched")
            continue
        if not old_file or not item:
            problems.append(f"{MIRRORS}: row needs old_file and item: {row!r}")
            continue
        if split_item_kind(item) is None:
            mirrored.add((old_file, item))
        if live:
            continue
        copy_file = row.get("copy_file")
        copy_item = row.get("copy_item")
        if not copy_file or not copy_item:
            problems.append(f"{MIRRORS}: row {item}: needs copy_file/copy_item or live=true")
            continue
        try:
            with open(os.path.join(root, old_file), encoding="utf-8") as handle:
                old_text = handle.read()
            with open(os.path.join(root, LANE_DIR, copy_file), encoding="utf-8") as handle:
                copy_text = handle.read()
        except FileNotFoundError as error:
            problems.append(f"{MIRRORS}: row {item}: missing file: {error.filename}")
            continue
        renames = row.get("rename", [])
        if not isinstance(renames, list) or not all(
            isinstance(rule, str) and "=" in rule for rule in renames
        ):
            problems.append(f"{MIRRORS}: row {item}: rename must be a list of 'from=to' strings")
            continue
        try:
            old_kind = split_item_kind(item)
            copy_kind = split_item_kind(copy_item)
            if (old_kind is None) != (copy_kind is None):
                raise ValueError("item and copy_item must be the same kind of item")
            if old_kind is not None:
                if old_kind[0] != copy_kind[0]:
                    raise ValueError("item and copy_item must be the same kind of item")
                old_body = extract_kind_item(old_text, *old_kind)
                copy_body = extract_kind_item(copy_text, *copy_kind)
            else:
                old_scope, _, old_name = item.rpartition("::")
                old_body = extract_item_body(old_text, old_scope, old_name or item)
                copy_scope, _, copy_name = copy_item.rpartition("::")
                # The copy scope's last segment is the impl/struct scope.
                copy_body = extract_item_body(copy_text, copy_scope.split("::")[-1], copy_name)
        except ValueError as error:
            problems.append(f"{MIRRORS}: row {item}: {error}")
            continue
        old_tokens = normalize_tokens(old_body)
        copy_tokens = apply_renames(normalize_tokens(copy_body), renames)
        if old_tokens != copy_tokens:
            diverge = next(
                (k for k, pair in enumerate(zip(old_tokens, copy_tokens)) if pair[0] != pair[1]),
                min(len(old_tokens), len(copy_tokens)),
            )
            problems.append(
                f"{MIRRORS}: row {item}: frozen copy differs from the old item "
                f"(first divergence at token {diverge}: "
                f"{old_tokens[diverge:diverge + 3]!r} vs {copy_tokens[diverge:diverge + 3]!r})"
            )
    for rel, item in sorted(ported - mirrored):
        problems.append(f"{MIRRORS}: ported item {rel}::{item} has no row")
    for rel, item in sorted(mirrored - ported):
        problems.append(f"{MIRRORS}: row {rel}::{item} is not a PORTED definition row")
    return problems


COPY_OF_RE = re.compile(r"Copy of\s+`([^`]+)`\s*(?:\n\s*///\s*)?\(`([^`:]+\.rs):(\d+)`\)")


def check_copy_anchors(root):
    """Every `Copy of `Item` (`file:line`)` anchor names a real declaration.

    The comment is documentation, but a wrong anchor misleads a reviewer
    into diffing the wrong item (a copy was once anchored to the wrong
    file). The item's last path segment must be declared (`fn`, `struct`,
    `enum`, `trait`, `const`, `type`) in that file within two lines of the
    cited line (doc and attribute lines sit between the line the anchor
    names and the keyword). Line numbers drift with edits; this keeps them
    honest instead of trusted.
    """
    problems = []
    base = os.path.join(root, LANE_DIR, "tests")
    for dirpath, _, names in os.walk(base):
        for name in sorted(names):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            for match in COPY_OF_RE.finditer(text):
                item, old_rel, line = match.group(1), match.group(2), int(match.group(3))
                last = item.split("::")[-1].split()[-1]
                try:
                    with open(os.path.join(root, old_rel), encoding="utf-8") as handle:
                        old_lines = blank_code(handle.read()).split("\n")
                except FileNotFoundError:
                    problems.append(f"{rel}: Copy of `{item}`: cited file {old_rel} does not exist")
                    continue
                decl = re.compile(
                    rf"\b(?:fn|struct|enum|trait|const|static|type|union)\s+{re.escape(last)}(?![A-Za-z0-9_])"
                )
                hits = [i + 1 for i, content in enumerate(old_lines) if decl.search(content)]
                if not any(abs(hit - line) <= 2 for hit in hits):
                    problems.append(
                        f"{rel}: Copy of `{item}` cites {old_rel}:{line}, "
                        f"which declares no `{last}` there (declared at {hits or 'nowhere'})"
                    )
    return problems


FRAGMENT_ROW_KEYS = frozenset({"old_file", "item", "lines", "copy_file", "state"})


def check_fragments(root):
    """Fragment rows (`MIRRORS.fragments.toml`): enclosing item unique,
    span inside its body, frozen text equal to the old lines."""
    problems = []
    path = os.path.join(root, FRAGMENTS)
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except Exception as error:  # noqa: BLE001 - reported, never raised
        return [f"{FRAGMENTS}: cannot parse TOML: {error}"]
    if set(data) != {"schema", "crate", "fragments"}:
        problems.append(f"{FRAGMENTS}: top-level keys must be exactly schema/crate/fragments")
    if data.get("schema") != 1:
        problems.append(f"{FRAGMENTS}: schema must be 1")
    if data.get("crate") != "scopekit-identity":
        problems.append(f"{FRAGMENTS}: crate must be scopekit-identity")
    rows = data.get("fragments", [])
    if not isinstance(rows, list):
        return problems + [f"{FRAGMENTS}: fragments must be a list"]
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) - FRAGMENT_ROW_KEYS:
            problems.append(f"{FRAGMENTS}: bad row keys: {row!r}")
            continue
        old_file = row.get("old_file")
        item = row.get("item")
        if (old_file, item) in seen:
            problems.append(f"{FRAGMENTS}: duplicate row for {old_file}::{item}")
            continue
        seen.add((old_file, item))
        lines = row.get("lines")
        copy_file = row.get("copy_file")
        state = row.get("state")
        label = f"{old_file}::{item}@{lines}"
        if state not in ("mirrored", "switched"):
            problems.append(f"{FRAGMENTS}: row {label}: state must be mirrored/switched")
            continue
        if not old_file or not item or not copy_file:
            problems.append(f"{FRAGMENTS}: row needs old_file, item and copy_file: {row!r}")
            continue
        if (
            not isinstance(lines, list)
            or len(lines) != 2
            or not all(isinstance(n, int) for n in lines)
            or lines[0] < 1
            or lines[1] < lines[0]
        ):
            problems.append(f"{FRAGMENTS}: row {label}: lines must be [start, end], 1-based")
            continue
        copy_path = os.path.join(root, LANE_DIR, copy_file)
        if state == "switched":
            if os.path.exists(copy_path):
                problems.append(f"{FRAGMENTS}: row {label}: switched row must delete its copy")
            continue
        try:
            with open(os.path.join(root, old_file), encoding="utf-8") as handle:
                old_text = handle.read()
            with open(copy_path, encoding="utf-8") as handle:
                copy_text = handle.read()
        except FileNotFoundError as error:
            problems.append(f"{FRAGMENTS}: row {label}: missing file: {error.filename}")
            continue
        try:
            scope, _, name = item.rpartition("::")
            open_line, close_line = item_body_lines(old_text, scope, name or item)
        except ValueError as error:
            problems.append(f"{FRAGMENTS}: row {label}: {error}")
            continue
        start, end = lines
        if not (open_line < start and end <= close_line):
            problems.append(
                f"{FRAGMENTS}: row {label}: span [{start}, {end}] is not inside "
                f"the body ({open_line}, {close_line}]"
            )
            continue
        old_lines = old_text.split("\n")
        if end > len(old_lines):
            problems.append(f"{FRAGMENTS}: row {label}: span past end of file")
            continue
        want = [line.rstrip() for line in old_lines[start - 1 : end]]
        got = [line.rstrip() for line in copy_text.split("\n")]
        if got and got[-1] == "":
            got.pop()
        if want != got:
            first = next(
                (
                    start + idx
                    for idx, (a, b) in enumerate(zip(want, got))
                    if a != b
                ),
                None,
            )
            detail = f"first difference at old line {first}" if first else "line count differs"
            problems.append(f"{FRAGMENTS}: row {label}: frozen fragment differs ({detail})")
    return problems


def declaration_at(text, line):
    """(kind, name, path) declared at `line`, following doc/attr lines down.

    Same tolerance as mirror-check: the keyword line itself or a doc,
    attribute or blank line directly above it.
    """
    blanked = blank_code(text).split("\n")
    code_lines = {idx + 1 for idx, content in enumerate(blanked) if content.strip()}
    # Candidate items: `fn/struct/enum Name` at/after `line`.
    candidates = []
    scope_stack = []  # (kind, name, depth)
    depth = 0
    for idx, content in enumerate(blanked, start=1):
        stripped = content.strip()
        mod_match = re.match(r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)", stripped)
        impl_match = re.match(r"impl(?:\s*<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*)", stripped)
        if mod_match and "{" in stripped:
            scope_stack.append((depth, mod_match.group(1)))
        elif impl_match and "{" in stripped:
            scope_stack.append((depth, impl_match.group(1)))
        item_match = re.match(
            r"(?:pub(?:\s*\([^)]*\))?\s+)?(fn|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", stripped
        )
        if item_match and idx >= line:
            scope = tuple(name for _, name in scope_stack)
            candidates.append((idx, item_match.group(2), "::".join((*scope, item_match.group(2)))))
        depth += stripped.count("{") - stripped.count("}")
        while scope_stack and scope_stack[-1][0] >= depth:
            scope_stack.pop()
    if not candidates:
        return None
    keyword = min(item[0] for item in candidates)
    if any(mid in code_lines for mid in range(line, keyword)):
        return None
    if line < keyword and line in code_lines:
        return None
    first = [item for item in candidates if item[0] == keyword]
    if len(first) > 1:
        return None
    kind = "fn" if first[0][1] not in ("struct", "enum") else first[0][1]
    return (kind, first[0][1], first[0][2])


def check_universe(records, site_rows, blanket_rows, labels, api):
    """Closure problems for one universe (dev or file)."""
    problems = []
    seen = set()
    prod_records = {key for key, (_, is_test) in records.items() if not is_test}
    for lineno, rel, line, symbol, kind, target, disp, _ in site_rows:
        label = kind[len("exact:"):] if kind.startswith("exact:") else kind
        if label not in labels:
            problems.append(f"line {lineno}: unknown kind {kind}")
            continue
        key = (rel, line, label)
        if key in seen:
            problems.append(f"line {lineno}: duplicate row for {rel}:{line} {label}")
            continue
        seen.add(key)
        if key not in records:
            problems.append(f"line {lineno}: no live record for {rel}:{line} {label}")
            continue
        live_symbol, is_test = records[key]
        if is_test:
            problems.append(f"line {lineno}: test-span line must be blanket-covered, not rowed")
        if live_symbol != symbol:
            problems.append(
                f"line {lineno}: symbol is {live_symbol}, row says {symbol}"
            )
        word = disp.split()[0] if disp.split() else ""
        if word in ("PORTED", "SERVED", "SHAPE"):
            if not (target.startswith("`") and target.endswith("`")):
                problems.append(f"line {lineno}: target must be backticked for {word}")
            elif target.strip("`") not in api:
                problems.append(f"line {lineno}: target {target} is not in this crate")
        elif word in ("STAYS", "OUT", "NOT"):
            if target != "-":
                problems.append(f"line {lineno}: target must be `-` for {word}")
            if len(disp.split()) < 2:
                problems.append(f"line {lineno}: {word} needs a reason")
        else:
            problems.append(f"line {lineno}: bad disposition {disp!r}")
    for rel, line, kind in sorted(prod_records - seen):
        symbol, _ = records[(rel, line, kind)]
        problems.append(f"missing row: {rel}:{line} ({symbol}, {kind})")
    # Blankets: every test record covered; every blanket non-vacuous.
    test_records = {key for key, (_, is_test) in records.items() if is_test}
    for lineno, glob, _ in blanket_rows:
        covered = {key for key in test_records if fnmatch.fnmatch(key[0], glob)}
        if not covered:
            problems.append(f"line {lineno}: blanket `{glob}` covers no test record")
    covered_all = set()
    for _, glob, _ in blanket_rows:
        covered_all |= {key for key in test_records if fnmatch.fnmatch(key[0], glob)}
    for rel, line, kind in sorted(test_records - covered_all):
        problems.append(f"uncovered test record: {rel}:{line} ({kind})")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description="scopekit-identity CALLERS.md closure check")
    parser.add_argument("--root", default=None)
    parser.add_argument("--emit-records", action="store_true")
    parser.add_argument("--universe", default="both", choices=("dev", "file", "both"))
    args = parser.parse_args(argv)
    if args.root:
        root = args.root
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    problems = []
    records = {}  # (rel, line, kind) -> (symbol, is_test)
    files, shared_crates = iter_rs_files(root)
    for rel in files:
        file_records, import_refusals = scan_file(root, rel)
        for line, symbol, kind, is_test in file_records:
            records[(rel, line, kind)] = (symbol, is_test)
        for _, refusal in import_refusals:
            problems.append(refusal)
    # Every scanned sibling tree must be an enumerated workspace
    # member (exact Path equality): unlisted code under crates/shared
    # is either mid-join (finish the members line in the same commit)
    # or sneaked past the workspace, and both red here with the typed
    # refusal.
    members = workspace_members(root)
    for crate in shared_crates:
        if not is_listed_shared_tree(f"crates/shared/{crate}", members):
            problems.append(
                f"unlisted shared tree: crates/shared/{crate} holds scanned .rs files "
                f"but is not a workspace member"
            )
    dev_records = {key: value for key, value in records.items() if key[2] in CALL_KIND_LABELS}
    file_records = {
        key: value for key, value in records.items() if key[2] in FILE_PATTERN_LABELS
    }
    if args.emit_records:
        wanted = set()
        if args.universe in ("dev", "both"):
            wanted |= CALL_KIND_LABELS
        if args.universe in ("file", "both"):
            wanted |= FILE_PATTERN_LABELS
        for (rel, line, kind) in sorted(records):
            if kind not in wanted:
                continue
            symbol, is_test = records[(rel, line, kind)]
            print(f"{rel}\t{line}\t{symbol}\t{kind}\t{'test' if is_test else 'prod'}")
        if problems:
            # Refusals and unlisted trees are verdicts, not rows: the
            # TSV still prints (evidence stays complete) but the exit
            # code refuses, like the closure path below.
            print(f"{len(problems)} problem(s):", file=sys.stderr)
            for problem in sorted(problems):
                print(f"  - {problem}", file=sys.stderr)
            return 1
        return 0
    with open(os.path.join(root, CALLERS), encoding="utf-8") as handle:
        callers_text = handle.read()
    site_rows, blanket_rows, file_site_rows, file_blanket_rows, parse_problems = parse_callers(
        callers_text
    )
    problems.extend(parse_problems)
    api = crate_api(root)
    # Site rows: match live records exactly, per universe.
    problems.extend(check_universe(dev_records, site_rows, blanket_rows, CALL_KIND_LABELS, api))
    problems.extend(
        check_universe(file_records, file_site_rows, file_blanket_rows, FILE_PATTERN_LABELS, api)
    )
    problems.extend(check_mirrors(root, site_rows + file_site_rows))
    problems.extend(check_fragments(root))
    problems.extend(check_copy_anchors(root))
    # Sibling shared crates actually scanned (derived from the walk;
    # this crate itself is the only exclusion). A sibling conversion
    # is a record above, never a blind spot. Printed on both paths so
    # a failure still shows the scanned set.
    print(f"shared crates scanned: {', '.join(shared_crates) if shared_crates else '(none)'}")
    if problems:
        print(f"{len(problems)} problem(s):", file=sys.stderr)
        for problem in sorted(problems):
            print(f"  - {problem}", file=sys.stderr)
        return 1
    fragment_rows = 0
    try:
        with open(os.path.join(root, FRAGMENTS), "rb") as handle:
            fragment_rows = len(tomllib.load(handle).get("fragments", []))
    except Exception:  # noqa: BLE001 - already reported above
        pass
    dev_prod = {key for key, (_, is_test) in dev_records.items() if not is_test}
    dev_test = {key for key, (_, is_test) in dev_records.items() if is_test}
    file_prod = {key for key, (_, is_test) in file_records.items() if not is_test}
    file_test = {key for key, (_, is_test) in file_records.items() if is_test}
    print(
        f"ok: {len(dev_prod)} production records rowed, "
        f"{len(dev_test)} test records blanket-covered, "
        f"{len(site_rows)} site rows, {len(blanket_rows)} blankets, "
        f"{fragment_rows} fragment row{'s' if fragment_rows != 1 else ''}"
    )
    print(
        f"ok-file: {len(file_prod)} production records rowed, "
        f"{len(file_test)} test records blanket-covered, "
        f"{len(file_site_rows)} site rows, {len(file_blanket_rows)} blankets"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
