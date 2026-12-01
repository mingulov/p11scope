#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The one shared exact-match decision for fake sudo reclaim pairs.

Every test harness that stands in for sudo routes chown/chmod-shaped
invocations through decide() here; nothing else in tests/ may match
reclaim operands (enforced by the fake-sudo contract suite, which
also pins RECLAIM_PIN to scripts/lib.sh, so lib.sh stays the single
source of truth: chmod runs first so the walk traverses mode-locked
trees, then chown hands the tree over, and either step failing fails
the reclaim).

Accepted shapes (argv as the fake binary receives it, sudo stripped):
  ["-n", "chmod", "-R", "u+rwX", OPERAND, ...]
  ["-n", "chown", "-R", "<uid>:<gid>", OPERAND, ...]
with at least one operand, every operand absolute without dot-dot and
under the configured root. Anything else yields REFUSAL_CODE.
Callers that need a narrower arity (one operand) pass max_operands.
No existence check: unmatched reclaim globs reach the harness
literally and fixture trees are deliberately partial.
"""
import os
import shlex
import sys
from pathlib import Path

REFUSAL_CODE = 94
REFUSAL_MESSAGE = "unknown external sudo operation"

# Pinned derivation of scripts/lib.sh reclaim_root_output: ((command,
# fixed flags after it, chained-with-||-return-1), ...). "{identity}"
# stands for "<uid>:<gid>" resolved at decision time. Order matters
# (chmod opens the walk first); test_fake_sudo pins this to lib.sh.
# The shipped form loops per operand past an existence guard (unmatched
# outputs are skipped, never reclaimed); both sudo lines chain.
RECLAIM_PIN = (
    ("chmod", ("-R", "u+rwX"), True),
    ("chown", ("-R", "{identity}"), True),
)


def parse_lib_sh(text):
    """Derive the pinned reclaim shape from lib.sh source.

    Returns the ((command, flags, chained)...) structure, or raises
    ValueError on any unexpected shape: wrong commands, order,
    flags, identity template, operands marker or chaining.
    """
    lines = text.splitlines()
    try:
        start = next(
            index for index, line in enumerate(lines)
            if line == "reclaim_root_output() {"
        )
    except StopIteration:
        raise ValueError("reclaim_root_output() { not found")
    body = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        if stripped == "}":
            break
        if not stripped or stripped.startswith("#"):
            continue
        body.append(stripped)
    else:
        raise ValueError("reclaim_root_output() { not closed")
    if (len(body) != 5 or body[0] != 'for _p in "$@"; do'
            or body[1] != '[ -e "$_p" ] || [ -L "$_p" ] || continue'
            or body[4] != "done"):
        raise ValueError(
            "expected the per-operand guard loop, found "
            f"{len(body)} body lines: {body!r}")
    parsed = []
    for line, command in zip(body[2:4], ("chmod", "chown")):
        chained = line.endswith("|| return 1")
        core = line[:-len("|| return 1")].strip() if chained else line
        try:
            parts = shlex.split(core)
        except ValueError as error:
            raise ValueError(f"unparseable reclaim line: {line!r}") from error
        if len(parts) != 6 or parts[:3] != ["sudo", "-n", command]:
            raise ValueError(f"not an exact sudo -n {command} line: {line!r}")
        if parts[5] != "$_p":
            raise ValueError(
                f"reclaim {command} must take its operand from $_p: {line!r}")
        flags = list(parts[3:5])
        if command == "chown":
            if flags[0] != "-R" or flags[1] != "$(id -u):$(id -g)":
                raise ValueError(f"unexpected chown flags: {line!r}")
            flags[1] = "{identity}"
        parsed.append((command, tuple(flags), chained))
    return tuple(parsed)


def confined(paths, root):
    """Every operand absolute, dot-dot-free and under root.

    The root is resolved (it names a real fixture directory) while
    operands stay lexical: unmatched reclaim globs reach the harness
    literally and must still confine.
    """
    root = Path(os.path.realpath(root))
    return bool(paths) and all(
        Path(value).is_absolute()
        and ".." not in Path(value).parts
        and Path(value).is_relative_to(root)
        for value in paths
    )


def refuse():
    """The shared loud refusal: message plus code, no traceback."""
    print(REFUSAL_MESSAGE, file=sys.stderr)
    return REFUSAL_CODE


def render_sh(root, identity):
    """Render the fixture sudo as POSIX shell with identical verdicts.

    Same contract as decide() (the pair is interpolated from
    RECLAIM_PIN, so the pin test guards it too), plus the
    exec-fallback for non-pair argv that passthrough harnesses need.
    Shell keeps hot paths (hundreds of sudo calls under tight
    timeouts) fast; test_rendered_shell_matches_decide proves
    verdict parity over the shared corpus. The root is resolved
    before embedding, matching confined().
    """
    ((first_cmd, first_flags, _), (second_cmd, second_flags, _)) = RECLAIM_PIN
    by_command = {first_cmd: first_flags, second_cmd: second_flags}
    if set(by_command) != {"chmod", "chown"}:
        raise ValueError("render_sh pins exactly the chmod/chown pair")
    chmod_flags = [flag.format(identity=identity) for flag in by_command["chmod"]]
    chown_flags = [flag.format(identity=identity) for flag in by_command["chown"]]
    if (len(chmod_flags) != 2 or len(chown_flags) != 2
            or any("{" in flag or "}" in flag
                   for flag in (*chmod_flags, *chown_flags))):
        raise ValueError("render_sh pins exactly two flags per command")
    (chmod_f1, chmod_f2), (chown_f1, chown_f2) = chmod_flags, chown_flags
    root = os.path.realpath(root)
    message = shlex.quote(REFUSAL_MESSAGE)
    chmod_f1, chmod_f2, chown_f1, chown_f2 = (
        shlex.quote(flag) for flag in (chmod_f1, chmod_f2, chown_f1, chown_f2)
    )
    return "\n".join([
        "#!/bin/sh",
        "# Generated by tests/python/fake_sudo.py render_sh: do not hand-edit.",
        f"ROOT={shlex.quote(str(root))}",
        f"refuse() {{ echo {message} >&2; exit {REFUSAL_CODE}; }}",
        "_cmd=${1-}",
        'if [ "$_cmd" = "-n" ]; then _cmd=${2-}; fi',
        "case $_cmd in",
        "  chown|chmod) ;;",
        "  *) "
        "[ \"${1-}\" = \"-n\" ] && shift; [ $# -ge 1 ] || refuse; exec \"$@\";;",
        "esac",
        "[ \"${1-}\" = \"-n\" ] || refuse",
        f"if [ \"$2\" = \"chmod\" ]; then F1={chmod_f1}; F2={chmod_f2}; "
        f"elif [ \"$2\" = \"chown\" ]; then F1={chown_f1}; F2={chown_f2}; "
        "else refuse; fi",
        "[ \"$#\" -ge 5 ] || refuse",
        "[ \"$3\" = \"$F1\" ] && [ \"$4\" = \"$F2\" ] || refuse",
        "shift 4",
        "[ $# -ge 1 ] || refuse",
        "for operand in \"$@\"; do",
        "  case $operand in /*) ;; *) refuse;; esac",
        "  case $operand in */../*|*/..|../*|..) refuse;; esac",
        "  case $operand in \"$ROOT\"|\"$ROOT\"/*) ;; *) refuse;; esac",
        "done",
        "exit 0",
        "",
    ])


def decide(sudo_argv, *, root, uid, gid, max_operands=None):
    """Exit code for one fake-sudo invocation: 0 or REFUSAL_CODE.

    sudo_argv is the complete argv the fake binary received, sudo
    itself stripped (leading -n required, exactly as lib.sh emits).
    Only the pinned reclaim pair confined to root is accepted;
    max_operands optionally caps the operand count for call sites
    that always pass a fixed number.
    """
    argv = list(sudo_argv)
    if not argv or argv[0] != "-n":
        return refuse()
    rest = argv[1:]
    identity = f"{uid}:{gid}"
    for command, flags, _chained in RECLAIM_PIN:
        if rest[:1] != [command]:
            continue
        want = [flag.format(identity=identity) for flag in flags]
        if rest[1:1 + len(want)] != want:
            return refuse()
        operands = rest[1 + len(want):]
        if max_operands is not None and len(operands) != max_operands:
            return refuse()
        return 0 if confined(operands, root) else refuse()
    return refuse()
