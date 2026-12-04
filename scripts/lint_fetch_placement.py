#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Structural placement lint: every network fetch in the release path runs
inside retry_fetch (scripts/fetch-retry.sh).

The placement property is decided on the shfmt AST (``shfmt --to-json``),
never on source text: comments, string data, heredoc bodies and case
patterns can never BE a CallExpr, so no spelling hides a fetch and no
spelling fakes one. ``docker pull`` inside an echo argument or a comment
is argv data, not a call; ``eval``/``su``-style opaque delegation fails
closed because the AST cannot resolve it.

Scope (pinned below, not discovered): the discover-lane driver script
(plus every file it sources, followed structurally), and the ``run:``
bodies of the two package jobs. Test-cell apt/curl sites in other jobs
fail loudly under their own step attribution and are out of scope;
extending the scope is a reviewed edit to WORKFLOW_JOBS.

Method per shell unit: parse with the pinned shfmt; walk every CallExpr;
skip leading VAR= assignments structurally; unwrap the pinned delegating
wrappers (timeout/sudo/command/xargs/setpriv/...); resolve the command
to a literal (basename after any slash) or a pinned variable command;
exempt whole retry_fetch calls; resolve the verb past known flag shapes;
flag the fetch pairs (docker pull/run/build/..., apk add/update/...,
apt-get/apt update/install/..., any direct curl/wget). ``sh -c``/``trap``
bodies and sourced files are extracted as literal words and recursed
into; a non-literal body fails closed. The function-definition multiset
per file is pinned exactly, in every spelling (shfmt normalizes
``name() {}`` and ``function name`` alike).

Variable commands need an explicit per-file allowlist: a command word
the parser cannot resolve could expand to anything, so a new one fails
loudly until it is allowlisted with its value provenance reviewed. Each
allowlisted name below names its provenance. Allowlisted calls are still
scanned: a fetch verb as an operand fails. Verb-less fetches through an
allowlisted name (a curl spelling) are a documented residual: they need
a coordinated value reassignment that code review sees, and the
allowlist membership itself is the tripwire. Opaque -c/-m/-e strings
(python -c, python -m pip) are code in another language: each execution
is pinned exactly per file, and anything unpinned fails closed.

Unknown flags on fetch-capable or delegating commands fail closed: the
tables below must be CORRECT (a bare flag listed as value-taking, or
vice versa, mis-resolves), while incompleteness is merely loud (extend
the tables with review). GitHub ``${{ }}`` expressions in workflow
bodies are expanded by GitHub before bash runs, so the checker models
each as one opaque variable word before parsing; the placement verdict
itself still comes from the AST.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

SHFMT_VERSION = "v3.15.0"
SHFMT_MODULE = "mvdan.cc/sh/v3/cmd/shfmt"

ROOT = Path(__file__).resolve().parent.parent

GITHUB_EXPR = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
DURATION = re.compile(r"^[0-9]+(\.[0-9]+)?[smhd]?$")
VARNAME_EQ = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Fetch-capable commands and the verbs that fetch. Anything else on
# these commands (docker create/start/inspect, apk info, apt-get check)
# is not a fetch and stays allowed.
FETCH_VERBS = {
    "docker": frozenset({"pull", "run", "build", "push", "manifest",
                         "search", "up"}),
    "apk": frozenset({"add", "update", "upgrade", "fetch"}),
    "apt-get": frozenset({"update", "install", "upgrade", "dist-upgrade",
                          "full-upgrade", "download", "source", "build-dep",
                          "reinstall", "satisfy"}),
    "apt": frozenset({"update", "install", "upgrade", "dist-upgrade",
                      "full-upgrade", "download", "source", "build-dep",
                      "reinstall", "satisfy"}),
}
# docker management groups: the verb follows the group word.
DOCKER_GROUPS = frozenset({"image", "container", "network", "volume",
                           "system", "builder", "buildx", "compose"})
# Verb-less fetchers: any direct call is a fetch.
CURL_CMDS = frozenset({"curl", "wget"})
FETCH_VERBS_ANY = frozenset().union(*FETCH_VERBS.values())

# Value-taking flags (skip the flag AND its value) for fetch-capable
# verb search. Every entry must TRULY take a value; an unknown flag
# fails closed instead, so omissions are loud, never holes.
VERB_VALUE_FLAGS = frozenset({
    "-o", "-S", "-c", "-t", "-H", "-l", "-X", "-p",
    "--config", "--config-file", "--context", "--host", "--log-level",
    "--target-release", "--repository", "--repositories-file", "--root",
    "--keys-dir", "--arch", "--tlscacert", "--tlscert", "--tlskey",
})
# Known bare flags on fetch-capable commands. Every entry must TRULY
# take no value; --opt=value forms are self-contained and need no entry.
VERB_BARE_FLAGS = frozenset({
    "-q", "-v", "-y", "-f", "-m", "-d", "-s", "-u",
    "--assume-yes", "--assume-no", "--no-cache", "--no-install-recommends",
    "--no-remove", "--no-scripts", "--no-download", "--no-upgrade",
    "--force-yes", "--fix-missing", "--show-upgraded", "--verbose-versions",
    "--download-only", "--simulate", "--print-uris",
})
# Value-taking flags for the delegating wrappers below. Same contract:
# truly value-taking only; unknown flags fail closed.
WRAPPER_VALUE_FLAGS = frozenset({
    "-u", "-g", "-p", "-r", "-t", "-C", "-D", "-a", "-n", "-P", "-s",
    "-d", "-I", "-E", "-o", "-e", "-i", "-w",
    "--user", "--group", "--reuid", "--regid", "--groups", "--inh-caps",
    "--ambient-caps", "--bounding-set", "--securebits", "--selinux-label",
    "--apparmor-profile", "--adjustment", "--unset", "--chdir",
    "--conflict-exit-code",
})
WRAPPER_BARE_FLAGS = frozenset({
    "-E", "-n", "-H", "-S", "-s", "-i", "-0", "-r", "-t", "-x", "-p", "-c",
    "-l", "--preserve-status", "--foreground", "--clear-groups",
    "--no-new-privs", "--reset-env",
})
# timeout's own value flags, then one duration word, then the command.
TIMEOUT_VALUE_FLAGS = frozenset({"-s", "--signal", "-k", "--kill-after"})
# Wrappers whose trailing words name the delegated command.
DELEGATING_WRAPPERS = frozenset({
    "timeout", "sudo", "command", "builtin", "exec", "env", "xargs",
    "setpriv", "nice", "nohup", "stdbuf", "flock",
})
# Delegation the AST cannot resolve: always a finding. Production has
# none; introducing one needs a rule, not a spelling.
OPAQUE_COMMANDS = frozenset({"su", "runuser", "chroot", "eval", "nsenter",
                              "unshare"})
# Shells whose -c bodies and script-file operands are followed.
FOLLOW_SHELLS = frozenset({"sh", "bash", "dash"})
# Literal interpreters whose -c/-m/-e strings are opaque code: each
# execution is pinned exactly (command, flag, body) per file, and
# anything else fails closed. The same rule covers variable commands,
# whose tool is unknown.
INTERPRETERS = frozenset({"python3", "python", "perl", "ruby"})
OPAQUE_EXEC_FLAGS = frozenset({"-c", "-m", "-e"})

# Pinned per-file expectations. funcs is the exact whole-file
# definition multiset (top level plus embedded bodies, every spelling).
# varcmds names the variable commands permitted in command position,
# with the provenance each value is reviewed against.
LINTED_FILES = {
    "scripts/verify-discover-containers.sh": {
        "funcs": {"self_test": 1, "discover_usage": 1,
                  "facts_identity_valid": 1, "bind_prepared_ledger": 1,
                  "network_readback": 1, "cleanup_network": 1,
                  "cleanup": 1, "create_owned": 1,
                  "create_discover_network": 1, "run_discover": 2},
        "varcmds": {"LANE14_PYTHON", "LANE14_STABLE_CARGO"},
        # The one opaque execution: stdlib secrets only, no network.
        "opaque_exec": {("LANE14_PYTHON", "-c",
                         "import secrets; print(secrets.token_hex(16))")},
    },
    "scripts/fetch-retry.sh": {
        # "@" is the delegation mechanism itself: the function runs
        # its fetch argv as "$@" (bare) or under timeout (wrapped).
        "funcs": {"retry_fetch": 1},
        "varcmds": {"@"},
        "opaque_exec": set(),
    },
    "scripts/cleanup-traps.sh": {
        "funcs": {},
        "varcmds": set(),
        "opaque_exec": set(),
    },
    "scripts/prepared-dependency-tools.sh": {
        "funcs": {"_p11scope_prepared_tools_clear_results": 1,
                  "_p11scope_prepared_tools_clear_scratch": 1,
                  "_p11scope_prepared_tools_canonical_executable": 1,
                  "_p11scope_prepared_tools_rustup_which": 1,
                  "_p11scope_prepared_tools_python_identifies": 1,
                  "_p11scope_prepared_tools_rustup_identifies": 1,
                  "_p11scope_prepared_tools_refuse": 1,
                  "p11scope_prepared_tools_select": 1},
        # Canonicalized by realpath -e plus a behavioral --version
        # identity check before anything runs through them.
        "varcmds": {"_p11scope_prepared_tools_rustup",
                    "_p11scope_prepared_tools_python"},
        "opaque_exec": set(),
    },
}
# Package jobs whose run: bodies are linted. A renamed job fails loudly;
# test-cell jobs keep their own loud step attribution and stay out.
WORKFLOW_JOBS = (
    {"workflow": ".github/workflows/upgrade-cells.yml",
     "job": "package-v072",
     "funcs": {},
     "varcmds": set(),
     "opaque_exec": set()},
    {"workflow": ".github/workflows/package-preview.yml",
     "job": "package",
     "funcs": {},
     "varcmds": set(),
     "opaque_exec": set()},
)


class LintError(Exception):
    """A placement-lint finding (message carries file:line)."""


def word_literal(word):
    """The static string of a word, or None if it can expand.

    Lit parts are literal, single-quoted parts are literal (no
    expansion inside), and double-quoted parts are literal only when
    every nested part is Lit. Anything else (parameter/command/
    arithmetic expansion, brace expansion, globs) is unresolvable.
    Unquoted glob metacharacters expand before execution, so a Lit
    carrying an active glob shape (*, ?, or a bracket class) is
    unresolvable too; a lone [ (the test builtin) is literal, and the
    same characters quoted are data and stay literal.
    """
    out = []
    for part in word.get("Parts", []):
        kind = part.get("Type")
        if kind == "Lit":
            value = part.get("Value", "")
            if "*" in value or "?" in value \
                    or re.search(r"\[.*\]", value):
                return None
            out.append(value)
        elif kind == "SglQuoted":
            if part.get("Dollar"):
                return None
            out.append(part.get("Value", ""))
        elif kind == "DblQuoted":
            inner = []
            for sub in part.get("Parts", []):
                if sub.get("Type") != "Lit":
                    return None
                inner.append(sub.get("Value", ""))
            out.append("".join(inner))
        else:
            return None
    return "".join(out)


def describe_word(word):
    """A short stable rendering of a command word for findings."""
    literal = word_literal(word)
    if literal is not None:
        return repr(literal)
    name = plain_variable(word)
    if name is not None:
        return f"${name}"
    kinds = []
    for part in word.get("Parts", []):
        kind = part.get("Type")
        if kind == "DblQuoted":
            kinds.append("DblQuoted[{}]".format(",".join(
                sub.get("Type", "?") for sub in part.get("Parts", []))))
        else:
            kinds.append(kind or "?")
    return "<{}>".format(",".join(kinds))


def plain_variable(word):
    """The variable name if the word is exactly $NAME, else None.

    Defaults, slices, lengths and ${NAME:-...} shapes are not plain:
    they can smuggle a value, so they fail closed at the call site.
    """
    parts = word.get("Parts", [])
    if len(parts) == 1 and parts[0].get("Type") == "ParamExp":
        param = parts[0]
    elif (len(parts) == 1 and parts[0].get("Type") == "DblQuoted"
            and len(parts[0].get("Parts", [])) == 1
            and parts[0]["Parts"][0].get("Type") == "ParamExp"):
        param = parts[0]["Parts"][0]
    else:
        return None
    if "Exp" in param or param.get("Length"):
        return None
    name = (param.get("Param") or {}).get("Value")
    return name or None


def parse_shell(shfmt, text, label):
    """Parse one shell unit with the pinned shfmt; raise LintError."""
    try:
        proc = subprocess.run(
            [shfmt, "--to-json"], input=text, capture_output=True,
            text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LintError(f"{label}: shfmt failed: {error}")
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip().splitlines()
        raise LintError(
            f"{label}: unparseable shell: {detail[0] if detail else proc.returncode}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        raise LintError(f"{label}: shfmt emitted invalid JSON: {error}")


def check_shfmt_version(shfmt):
    try:
        proc = subprocess.run(
            [shfmt, "--version"], capture_output=True, text=True,
            timeout=120)
    except OSError as error:
        raise LintError(f"shfmt failed: {error}")
    version = (proc.stdout or "").strip()
    if version != SHFMT_VERSION:
        raise LintError(
            f"shfmt is {version!r}, want pinned {SHFMT_VERSION}")


def skip_flags(words, start, value_flags, bare_flags, label,
               stop_on_unresolvable=False):
    """Skip flag words; return the index of the first operand.

    Value-taking flags consume their value blindly; --opt=value forms
    are self-contained; unknown flags fail closed (the tables must be
    correct, while omissions stay loud, never holes). A non-literal
    word cannot be classified and fails closed, unless
    stop_on_unresolvable returns its index to the caller instead.
    """
    index = start
    while index < len(words):
        literal = word_literal(words[index])
        if literal is None:
            if stop_on_unresolvable:
                return index
            raise LintError(f"{label}: unresolvable word before the verb")
        if literal == "--":
            return index + 1
        if literal in value_flags:
            index += 2
        elif literal in bare_flags:
            index += 1
        elif literal.startswith("--") and "=" in literal:
            index += 1
        elif literal.startswith("-") and literal != "-":
            raise LintError(
                f"{label}: unknown flag {literal!r} defeats verb resolution")
        else:
            return index
    return index


def find_fetch_verb(cmd, words, label):
    """Resolve (cmd, verb) for a fetch-capable command.

    Returns the verb, following one docker management-group word.
    A missing or unresolvable verb fails closed: the call names a
    fetcher, so silence would be a hole.
    """
    index = skip_flags(words, 0, VERB_VALUE_FLAGS, VERB_BARE_FLAGS, label)
    if index >= len(words):
        raise LintError(f"{label}: {cmd} without a resolvable verb")
    verb = word_literal(words[index])
    if verb is None:
        raise LintError(f"{label}: {cmd} with an unresolvable verb")
    if cmd == "docker" and verb in DOCKER_GROUPS:
        index = skip_flags(words, index + 1, VERB_VALUE_FLAGS,
                           VERB_BARE_FLAGS, label)
        if index >= len(words):
            raise LintError(f"{label}: docker {verb} without a verb")
        verb = word_literal(words[index])
        if verb is None:
            raise LintError(f"{label}: docker {verb} verb unresolvable")
    return verb


def unwrap_delegation(words, label):
    """Unwrap delegating wrappers; return the remaining words.

    timeout consumes its flags plus one duration word (a non-literal
    duration is skipped blindly: the placement verdict only needs the
    wrapped command). flock consumes its lock file. ``command -v`` is a
    query, not a delegation. An unresolvable command word fails closed.
    """
    words = list(words)
    while words:
        first = word_literal(words[0])
        if first is None:
            return words
        cmd = first.rsplit("/", 1)[-1]
        if cmd not in DELEGATING_WRAPPERS:
            return words
        if cmd == "command":
            # -v/-V before the command make it a query, not a
            # delegation; the same words after it belong to the
            # delegated command and must not exempt it.
            for word in words[1:]:
                literal = word_literal(word)
                if literal is None or literal == "--" \
                        or not literal.startswith("-") or literal == "-":
                    break
                if literal in ("-v", "-V"):
                    return []
        if cmd == "timeout":
            index = skip_flags(words, 1, TIMEOUT_VALUE_FLAGS,
                               WRAPPER_BARE_FLAGS, label,
                               stop_on_unresolvable=True)
            if index >= len(words):
                return []
            duration = word_literal(words[index])
            if duration is None:
                # A variable duration only hides the bound, never the
                # placement: the wrapped command still resolves below.
                words = words[index + 1:]
            elif DURATION.match(duration):
                words = words[index + 1:]
            else:
                raise LintError(
                    f"{label}: timeout without a duration before {duration!r}")
        elif cmd == "flock":
            index = skip_flags(words, 1, WRAPPER_VALUE_FLAGS,
                               WRAPPER_BARE_FLAGS, label)
            words = words[index + 1:]
        else:
            index = skip_flags(words, 1, WRAPPER_VALUE_FLAGS,
                               WRAPPER_BARE_FLAGS, label)
            words = words[index:]
    return words


def resolve_source(path, root):
    """Resolve a sourced/executed shell path under the repo root."""
    if path.startswith("/src/"):
        path = path[len("/src/"):]
    candidate = root / path
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    if resolved.is_file():
        return resolved
    return None


class Checker:
    """One lint run over the pinned scope."""

    def __init__(self, root, shfmt):
        self.root = root
        self.shfmt = shfmt
        self.findings = []
        self.visited_files = set()
        self.file_funcs = {}
        self.scopes = {}
        # Every retry_fetch call shape (label plus the literal argv
        # words, None for unresolvable ones), for the workflow
        # call-shape test to pin exactly.
        self.retry_calls = []
        self.calls = 0
        self.units = 0

    def fail(self, message):
        self.findings.append(message)

    def check_unit(self, text, label, relpath):
        """Parse and walk one shell unit (file, embedded body, step)."""
        try:
            tree = parse_shell(self.shfmt, text, label)
        except LintError as error:
            self.fail(str(error))
            return
        self.units += 1
        self.walk(tree, label, relpath, line=1)

    def walk(self, node, label, relpath, line):
        if isinstance(node, dict):
            # Every node carries its own Pos (Stmt nodes have no Type
            # key in shfmt output); the call's own line wins.
            pos = node.get("Pos") or {}
            line = pos.get("Line", line)
            kind = node.get("Type")
            if kind == "CallExpr":
                self.check_call(node, f"{label}:{line}", relpath)
            elif kind == "FuncDecl":
                name = (node.get("Name") or {}).get("Value", "")
                bucket = self.file_funcs.setdefault(relpath, {})
                bucket[name] = bucket.get(name, 0) + 1
            for child in node.values():
                self.walk(child, label, relpath, line)
        elif isinstance(node, list):
            for child in node:
                self.walk(child, label, relpath, line)

    def check_call(self, call, label, relpath):
        self.scan_argv_shell(call.get("Args", []), label, relpath)
        self.check_words(call.get("Args", []), label, relpath)

    def scan_argv_shell(self, words, label, relpath):
        """Recurse into sh -c bodies hiding in any argv position.

        Container commands (docker create ... sh -ec '...') carry
        live shell as plain arguments; the bodies are extracted as
        literal words and linted like any other unit. A bare sh in
        argv without -c names image content, not release-path shell,
        and stays out of scope.
        """
        for index, word in enumerate(words):
            literal = word_literal(word)
            if literal is None:
                continue
            if literal.rsplit("/", 1)[-1] not in FOLLOW_SHELLS:
                continue
            if index + 1 >= len(words):
                continue
            flag = word_literal(words[index + 1])
            if flag is None or not re.match(r"^-[A-Za-z]*c[A-Za-z]*$",
                                            flag):
                continue
            if index + 2 >= len(words):
                self.fail(f"{label}: {literal} -c without a body")
                return
            body = word_literal(words[index + 2])
            if body is None:
                self.fail(f"{label}: {literal} -c with a non-literal body")
                return
            self.check_unit(body, f"{label}[{literal} -c]", relpath)

    def check_words(self, words, label, relpath):
        if not words:
            return
        self.calls += 1
        try:
            remaining = unwrap_delegation(words, label)
        except LintError as error:
            self.fail(str(error))
            return
        if not remaining:
            return
        scope = self.scopes.get(relpath, {})
        varcmds = scope.get("varcmds", set())
        first = word_literal(remaining[0])
        if first is None:
            name = plain_variable(remaining[0])
            if name is None or name not in varcmds:
                self.fail(
                    f"{label}: unresolvable command "
                    f"{describe_word(remaining[0])} outside the pinned "
                    f"variable-command set")
                return
            self.check_variable_call(remaining[1:], label, name, scope)
            return
        cmd = first.rsplit("/", 1)[-1]
        if not cmd:
            return
        if cmd in OPAQUE_COMMANDS:
            self.fail(f"{label}: opaque delegation via {cmd}")
            return
        if cmd == "alias":
            self.fail(f"{label}: aliases defeat static resolution")
            return
        if cmd == "retry_fetch":
            # The one owner: its argv IS the fetch, verified by the
            # behavioral suite and pinned per call site. Shapes are
            # recorded for the call-shape test (quote removal already
            # applied by the parser, so spellings normalize).
            self.retry_calls.append(
                (label, tuple(word_literal(word) for word in remaining[1:])))
            return
        if cmd in FOLLOW_SHELLS:
            self.check_shell_exec(cmd, remaining[1:], label, relpath)
            return
        if cmd in (".", "source"):
            self.check_source(remaining[1:], label, relpath)
            return
        if cmd == "trap":
            self.check_trap(remaining[1:], label, relpath)
            return
        if cmd == "find":
            self.check_find(remaining[1:], label, relpath)
            return
        if cmd in INTERPRETERS:
            self.check_opaque_exec(remaining[1:], label, cmd, scope)
            return
        if cmd in CURL_CMDS:
            self.fail(f"{label}: {cmd} fetch outside retry_fetch")
            return
        if cmd in FETCH_VERBS:
            try:
                verb = find_fetch_verb(cmd, remaining[1:], label)
            except LintError as error:
                self.fail(str(error))
                return
            if verb in FETCH_VERBS[cmd]:
                self.fail(f"{label}: {cmd} {verb} outside retry_fetch")
            return

    def check_opaque_exec(self, words, label, name, scope):
        """Check -c/-m/-e strings against the pinned opaque set.

        The string is code in another language, so each execution is
        pinned exactly (command, flag, body) and anything else fails
        closed; a changed string re-triggers review instead of sliding
        through.
        """
        pinned = scope.get("opaque_exec", set())
        index = 0
        while index < len(words):
            literal = word_literal(words[index])
            if literal not in OPAQUE_EXEC_FLAGS:
                index += 1
                continue
            if index + 1 >= len(words):
                self.fail(f"{label}: {name} {literal} without a body")
                return
            body = word_literal(words[index + 1])
            if body is None:
                self.fail(f"{label}: {name} {literal} with a non-literal body")
                return
            if (name, literal, body) not in pinned:
                self.fail(
                    f"{label}: {name} {literal} runs unpinned opaque code")
                return
            index += 2

    def check_variable_call(self, words, label, name, scope):
        """Scan an allowlisted variable command's operands.

        The tool is unknown, so no flag table applies: every literal
        operand is checked, and the check over-flags by design (a value
        mistaken for an operand can only add findings, never remove
        them). A non-literal first operand could be the verb and fails
        closed; later ones are opaque values and are skipped.
        """
        self.check_opaque_exec(words, label, name, scope)
        seen_operand = False
        skip_next = False
        index = 0
        while index < len(words):
            literal = word_literal(words[index])
            if skip_next:
                # The opaque-rule body above owns this word already.
                skip_next = False
                index += 1
                continue
            if literal is None:
                if not seen_operand:
                    # The first operand may be the verb; anything
                    # later is an opaque value, not a verb.
                    head = [word_literal(word) for word in words[:index]]
                    if all(word is not None and word.startswith("-")
                           for word in head):
                        self.fail(
                            f"{label}: {name} with an unresolvable verb")
                        return
                index += 1
                continue
            if literal in OPAQUE_EXEC_FLAGS:
                skip_next = True
                index += 1
                continue
            if literal.startswith("-") and literal != "-":
                index += 1
                continue
            seen_operand = True
            if literal in DOCKER_GROUPS:
                following = [word_literal(word)
                             for word in words[index + 1:]
                             if word_literal(word) is not None
                             and not word_literal(word).startswith("-")]
                if following and following[0] in FETCH_VERBS_ANY:
                    self.fail(
                        f"{label}: {name} runs a fetch verb outside "
                        f"retry_fetch")
                    return
                index += 1
                continue
            if literal in FETCH_VERBS_ANY:
                self.fail(
                    f"{label}: {name} runs a fetch verb outside retry_fetch")
                return
            index += 1

    def check_shell_exec(self, cmd, words, label, relpath):
        """Follow sh script-file operands in command position.

        The argv scan owns every -c body (command position included),
        so anything with a -c flag returns here; a bare sh without -c
        and without a script operand reads stdin and needs nothing.
        """
        for word in words:
            literal = word_literal(word)
            if literal is not None and re.match(r"^-[A-Za-z]*c[A-Za-z]*$",
                                                literal):
                return
        target = None
        for word in words:
            literal = word_literal(word)
            if literal is None:
                self.fail(f"{label}: {cmd} with an unresolvable argument")
                return
            if literal.startswith("-") or literal.startswith("+"):
                continue
            target = literal
            break
        if target is None:
            return
        resolved = resolve_source(target, self.root)
        if resolved is None:
            self.fail(f"{label}: {cmd} runs an unresolvable file {target!r}")
            return
        self.check_file(resolved)

    def check_source(self, words, label, relpath):
        if not words:
            return
        target = word_literal(words[0])
        if target is None:
            self.fail(f"{label}: source with a non-literal path")
            return
        resolved = resolve_source(target, self.root)
        if resolved is None:
            self.fail(f"{label}: source of an unresolvable file {target!r}")
            return
        self.check_file(resolved)

    def check_trap(self, words, label, relpath):
        """Recurse into literal trap-handler bodies."""
        for word in words:
            literal = word_literal(word)
            if literal is None:
                self.fail(f"{label}: trap with an unresolvable argument")
                return
        literals = [word_literal(word) for word in words]
        if "-p" in literals:
            return
        handlers = [word for word, literal in zip(words, literals)
                    if literal != "-" and not literal.startswith("-")]
        if not handlers:
            return
        body = word_literal(handlers[0])
        self.check_unit(body, f"{label}[trap]", relpath)

    def check_find(self, words, label, relpath):
        """Resolve find -exec commands; anything else is not a call."""
        index = 0
        while index < len(words):
            literal = word_literal(words[index])
            if literal in ("-exec", "-execdir", "-ok", "-okdir"):
                if index + 1 >= len(words):
                    self.fail(f"{label}: find {literal} without a command")
                    return
                rest = [word for word in words[index + 1:]
                        if word_literal(word) not in (";", "+")]
                self.check_words(rest, f"{label}[find {literal}]", relpath)
                return
            index += 1

    def check_file(self, path):
        relpath = str(path.relative_to(self.root))
        if relpath in self.visited_files:
            return
        if relpath not in LINTED_FILES:
            self.fail(f"{relpath}: sourced file outside the pinned scope")
            return
        self.visited_files.add(relpath)
        try:
            text = path.read_text()
        except OSError as error:
            self.fail(f"{relpath}: unreadable: {error}")
            return
        self.scopes[relpath] = LINTED_FILES[relpath]
        self.check_unit(text, relpath, relpath)

    def check_workflow_job(self, workflow, job, funcs, scope):
        path = self.root / workflow
        try:
            document = yaml.safe_load(path.read_text())
        except OSError as error:
            self.fail(f"{workflow}: unreadable: {error}")
            return
        jobs = (document or {}).get("jobs", {})
        if job not in jobs:
            self.fail(f"{workflow}: scoped job {job!r} is gone (renamed?)")
            return
        steps = jobs[job].get("steps", [])
        count = 0
        for number, step in enumerate(steps):
            body = (step or {}).get("run")
            if not body:
                continue
            count += 1
            # GitHub expands ${{ }} before bash runs; model each as
            # one opaque variable word so resolution fails closed
            # wherever it matters, then parse the AST.
            model = GITHUB_EXPR.sub("$__GITHUB_EXPR", body)
            label = f"{workflow}:{job}#step{number}"
            self.scopes[f"{workflow}:{job}"] = scope
            self.check_unit(model, label, f"{workflow}:{job}")
        if count == 0:
            self.fail(f"{workflow}:{job} has no run: steps to lint")
        bucket = self.file_funcs.pop(f"{workflow}:{job}", {})
        if bucket != funcs:
            self.fail(
                f"{workflow}:{job} defines {sorted(bucket)}; "
                f"want {sorted(funcs)}")

    def check_scope(self, files, jobs, enforce_visit):
        for relpath in files:
            self.check_file(self.root / relpath)
        for spec in jobs:
            self.check_workflow_job(spec["workflow"], spec["job"],
                                    spec["funcs"], spec)
        for relpath, spec in LINTED_FILES.items():
            if relpath not in self.visited_files:
                if enforce_visit:
                    self.fail(f"{relpath}: pinned file was never visited")
                continue
            found = self.file_funcs.get(relpath, {})
            if found != spec["funcs"]:
                self.fail(
                    f"{relpath}: function set {sorted(found)} differs "
                    f"from the pinned {sorted(spec['funcs'])}")
        return self.findings


def main(argv):
    parser = argparse.ArgumentParser(
        description="fail if a network fetch runs outside retry_fetch")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--shfmt", default=None)
    parser.add_argument("--print-shfmt-version", action="store_true")
    parser.add_argument("--file", action="append", default=[])
    parser.add_argument("--job", action="append", default=[])
    args = parser.parse_args(argv)
    if args.print_shfmt_version:
        print(SHFMT_VERSION)
        return 0
    if not args.shfmt:
        print("placement lint: --shfmt PATH is required",
              file=sys.stderr)
        return 1
    root = Path(args.root)
    try:
        check_shfmt_version(args.shfmt)
    except LintError as error:
        print(f"placement lint: {error}", file=sys.stderr)
        return 1
    if not args.file and not args.job:
        files = ["scripts/verify-discover-containers.sh",
                 "scripts/fetch-retry.sh"]
        jobs = list(WORKFLOW_JOBS)
        enforce_visit = True
    else:
        files = args.file
        jobs = []
        for spec in args.job:
            workflow, _, job = spec.partition(":")
            match = next((entry for entry in WORKFLOW_JOBS
                          if entry["workflow"] == workflow
                          and entry["job"] == job), None)
            if match is None:
                print(f"placement lint: job {spec!r} outside the scope",
                      file=sys.stderr)
                return 1
            jobs.append(match)
        enforce_visit = False
    checker = Checker(root, args.shfmt)
    findings = checker.check_scope(files, jobs, enforce_visit)
    for finding in findings:
        print(finding)
    print(f"placement lint: {checker.units} units, {checker.calls} calls, "
          f"{len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
