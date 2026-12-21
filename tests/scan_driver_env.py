#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical driver-environment inventory for the coverage closure.

Scans every Python/shell source under the workspace root (except build
outputs, vendored inputs and version control) for subprocess spawns
that replace the environment, plus every shell privilege/context
wrapper, and derives the script-execution graph (Rust tests -> scripts,
scripts -> scripts). File selection is decided by execution, not by
suffix: besides `.py`/`.sh`/`.sh.in`/`.rs` names, every file carrying
a `#!` interpreter line is scanned as shell or Python (anything else
rows `unknown-interpreter` and fails flat). The
`coverage_driver_closure` Rust test pins the emitted site inventory
byte for byte and re-derives reachability, so a new, moved or edited
site fails until a human dispositions it.

Site constructs (Python, via AST):
- run-env/popen-env/call-env/check-call-env/check-output-env: a
  subprocess call with an explicit `env=` (no-env calls inherit and
  are not sites).
- exec-ve/posix-spawn-env/spawn-e: `os.execve/execvpe`,
  `os.posix_spawn`, `os.spawnvpe/spawnlpe` with an environment.
- async-exec-env: `asyncio.create_subprocess_exec/shell`, with or
  without `env=` (without, the program still spawns and inherits).
- py-sudo/py-su/py-runuser/py-chroot/py-setpriv: argv headed by a
  privilege/context wrapper, past `timeout`/`flock`/runner chains
  (`xargs`/`find -exec` included); mirrors the shell `sh-*` rows.
- run-dynamic: a computed program (call, subscript, f-string, bare
  name with no binding), or a runner-headed argv (`timeout 5
  *args`) whose child is dynamic.
- py-env-i: `env -i` argv (the scrubbed child); py-env-u-llvm:
  `env -u LLVM_PROFILE_FILE` (attached `-uVAR` included);
  py-env-llvm: `env LLVM_PROFILE_FILE=x` (an override, pinnable).
  `env -S` values and `shell=True` command strings are shell code
  and go through the shell classifier below.
- environ-clear: `os.environ.clear()`; environ-del-llvm: popping or
  deleting exactly `LLVM_PROFILE_FILE`; environ-del-dynamic: popping
  or deleting a non-constant key (unprovable, review it).
- mock-clear: `mock.patch.dict(os.environ, ..., clear=True)`.
- preexec-fn: `preexec_fn=` on any spawn (the callee must not touch
  the environment; same-file and directly imported callees are
  checked, deeper calls are review-bounded).
Site constructs (shell, quote-aware): sh-env-i, sh-sudo
(including `$VAR` uses where `VAR` holds a sudo argv), sh-su,
sh-runuser, sh-chroot, sh-setpriv, constant `sh -c` bodies
(scanned recursively), `$(...)`/backtick/`<(...)`/`>(...)`/`(...)`
spans (scanned recursively), sh-dynamic-head (an unresolved
command head), sh-eval-dynamic (an `eval` of runtime-determined
code; a constant argument recurses as shell) and sh-unbalanced
(text ending inside a quote or span, or past the recursion
cap: unscanned content, fails flat). `unset`/`env -u`/unexport
forms are silent unless they name `LLVM_PROFILE_FILE`, which
fails flat (see `llvm_scrubs`). A leading
`LLVM_PROFILE_FILE=x` assignment prefix is an override row
(`sh-env-llvm`), like `env LLVM_PROFILE_FILE=x`.
Rust-secreted scripts: rs-shebang rows pin every `#!/bin/sh` (or env)
string in Rust sources (generated fixture scripts).

Edges: Rust execution windows (`run_ok`, `run_native_python_suite`,
`run_group`, `Command::new` chains, plus `let`/`const` indirection
for suite paths) to script literals; Python constant program paths
(`subprocess` first arguments, instance `sh`/`python3` wrappers) to
scripts, plus same-file runner forwarding (`self.command([...])`
list literals treated as argv, with the env keyword mapped through
the runner's parameter) and dynamic-argv constant suffixes through
path-building calls (`str`/`fspath`/`joinpath`/`os.path.join`/
`Path`); shell `sh`/`bash`/`.`/`source`/`python3` constants to
scripts. Imports (`import`, `from`-imports, `runpy.run_path`,
`importlib` file loads) form a separate graph for the scrubbed-env
transitive check: suites launched with a cleared environment must
reach no spawn at all.

Output (stdout) is one JSON object: `sites` (file, scope,
occurrence, line, col, construct, program, env), `edges`
(`[from, to]` pairs; Rust files keep their own `rel`), `imports`, `spawn_free`
(per-Python-file, any child creation counts), `scrubbed_roots`
(suites launched through an `env_clear` chain), `unresolved`
(script-like literals in execution windows that name no file),
`llvm_scrubs` (`LLVM_PROFILE_FILE` unsets, flat failure),
`preexec_clashes` (files pairing `preexec_fn=` with an environment
clear, flat failure), `files` (per-kind scanned counts) and
`scanned` (the sorted scanned-file set the guard pins, so no
executable file leaves the inventory silently).
`--self-test` runs the shape canaries below
(one positive and negative control per construct family) and exits
nonzero on any miss.
"""

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# spike/ holds unbuilt experiments (asserted outside the workspace by
# the Rust closure guard): never compiled, never executed.
SKIP_DIRS = {"target", ".git", "third-party", "spike"}

LLVM = "LLVM_PROFILE_FILE"

PY_SPAWN_FUNCS = {
    "run", "Popen", "call", "check_call", "check_output",
    "execv", "execvp", "execve", "execvpe", "spawnl", "spawnle",
    "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
    "spawnvpe", "posix_spawn", "system",
}
PY_EXEC_ENV_FUNCS = {"execve", "execvpe", "posix_spawn", "spawnve", "spawnvpe",
                     "spawnle", "spawnlpe"}
PY_SUBPROCESS_ENV_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
PY_ASYNC_ENV_FUNCS = {"create_subprocess_exec", "create_subprocess_shell"}

# Spawn indicators inside a `python3 -c` body: a body without any of
# these cannot launch a subprocess, so it needs no edge and no row.
CODE_SPAWN_RE = re.compile(
    r"subprocess|Popen|os\.system|os\.exec|os\.spawn|os\.posix_spawn"
    r"|create_subprocess|check_output|check_call|multiprocessing")

SH_WRAPPERS = ("sudo", "su", "runuser", "chroot", "setpriv")
RS_EXEC_CALLS = ("run_ok(", "run_native_python_suite(", "run_group(",
                 "Command::new(")
RS_INTERPRETERS = {"python3", "/usr/bin/python3", "sh", "/bin/sh", "bash",
                   "/bin/bash", "timeout", "setsid"}


def iter_sources():
    """Yield (relative path, absolute path) for scanned sources.

    Suffix-selected (`.py`/`.sh`/`.sh.in`/`.rs`) plus every
    `#!`-carrying file: executability decides, not the name.
    """
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".")
            and d != "__pycache__"
        )
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if source_kind(name, full) is not None:
                yield str(full.relative_to(ROOT)), full


def is_source_name(name):
    """Scanned suffixes (shell templates are shell)."""
    return name.endswith((".py", ".sh", ".sh.in", ".rs"))


def shebang_kind_of_line(first):
    """`sh`/`py`/`unknown` for a file's first line, else None.

    `first` is raw bytes: only an ASCII `#!` line classifies.
    `env` dispatch resolves through flags to the program name; a
    shebang that names no mappable interpreter is `unknown`
    (fail-closed), and a non-shebang file is None (not a source).
    """
    if not first.startswith(b"#!"):
        return None
    try:
        text = first[2:].decode("ascii").strip()
    except UnicodeDecodeError:
        return "unknown"
    words = text.split()
    if not words:
        return "unknown"
    prog = os.path.basename(words[0])
    if prog == "env":
        rest = [word for word in words[1:]
                if not word.startswith("-")]
        if not rest:
            return "unknown"
        prog = os.path.basename(rest[0]).strip("\"'")
        if not prog:
            return "unknown"
    if prog in ("sh", "bash", "dash", "ash"):
        return "sh"
    if prog in ("python3", "python"):
        return "py"
    return "unknown"


def source_kind(name, full):
    """`py`/`sh`/`rs`/`unknown` for a scanned file, else None.

    Suffixes decide first (templates are shell); anything else is
    scanned only for a `#!` line, probed from a regular file (a
    dangling symlink or fifo cannot execute, so it is not a
    source; suffixed names keep their fail-closed unreadable row).
    """
    if name.endswith(".py"):
        return "py"
    if name.endswith((".sh", ".sh.in")):
        return "sh"
    if name.endswith(".rs"):
        return "rs"
    try:
        if not full.is_file():
            return None
        with open(full, "rb") as handle:
            first = handle.readline(200)
    except OSError:
        return None
    return shebang_kind_of_line(first)


def norm_expr(segment, limit=120):
    """Collapse whitespace and truncate an AST source segment."""
    if segment is None:
        return "-"
    return re.sub(r"\s+", " ", segment).strip()[:limit]


class PyScope(ast.NodeVisitor):
    """Per-file Python facts: sites, spawn flag, imports, const paths."""

    def __init__(self, rel, text):
        self.rel = rel
        self.text = text
        self.tree = ast.parse(text)
        self.stack = []
        self.class_depth = 0
        self.sites = []
        self.spawn = False
        self.imports = []
        self.const_paths = {}
        self.local_paths = {}
        self.subprocess_names = set()
        self.has_environ_clear = False
        self.preexec_exprs = []
        self.edges = []
        # (scope, name) -> [base, llvm] for env-dict bindings: base is
        # inherit (os.environ-derived), rebuilt (fresh dict) or opaque
        # (param/call/alias/complex); llvm is ok/no/unknown (whether
        # LLVM_PROFILE_FILE survives to the child). Only LLVM's fate
        # is tracked: other keys cannot cause profraw strays. Only
        # names actually passed as env= are tracked (seed-gated);
        # every other dict's pops/dels stay silent.
        self.env_shapes = {}
        self.env_candidates = set()
        self.env_attr_candidates = set()
        self.env_param_seeds = set()
        self._branch_depth = 0
        self._seed_env_names(self.tree, [])
        self.module_env_names = {
            name for (_, name) in self.env_candidates}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom) \
                    and node.module == "subprocess":
                for alias in node.names:
                    self.subprocess_names.add(alias.asname or alias.name)
        self.runners = self._collect_runners()

    def scope(self):
        return ".".join(self.stack) if self.stack else "<module>"

    def _is_argv_spawn_call(self, node):
        """visit_Call's spawn predicate minus `os.system`.

        `system` takes shell text, not argv, so it never makes a
        runner (its helper row still covers the spawn itself).
        """
        dotted, attr = self.call_name(node)
        base = dotted.split(".")[0] if dotted else ""
        spawned = (
            (base == "subprocess" and attr in PY_SPAWN_FUNCS)
            or (dotted in self.subprocess_names)
            or (base == "os" and attr in PY_SPAWN_FUNCS)
            or (base in ("asyncio",) and attr in PY_ASYNC_ENV_FUNCS)
        )
        return spawned and attr != "system"

    def _collect_runners(self):
        """name -> runner record for same-file argv forwarders.

        A runner is a function whose first data parameter flows
        straight into a subprocess argv (positional, `*args`, or
        the `args=` keyword). The record is (argv_param, env_kind,
        env_detail, env_pos, had_self): env_kind `param` maps the
        call site's keyword/positional argument, `none` inherits,
        and a hardcoded env rides as `const` (shown, read it in the
        runner). Name-keyed: identical shapes merge, anything else
        with the same name drops the record (a wrong env map
        misleads; the helper rows still cover the spawn). Runners
        with several distinct env shapes stay unrecorded likewise.
        """
        runners = {}
        for node in ast.walk(self.tree):
            if not isinstance(node, (ast.FunctionDef,
                                      ast.AsyncFunctionDef)):
                continue
            all_pos = [arg.arg for arg in
                       list(node.args.posonlyargs) + list(node.args.args)]
            params = list(all_pos)
            had_self = bool(params and params[0] in ("self", "cls"))
            if had_self:
                params = params[1:]
            if not params:
                continue
            argv_param = params[0]
            kwonly = {arg.arg for arg in node.args.kwonlyargs}
            specs = []
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call) \
                        or not self._is_argv_spawn_call(sub):
                    continue
                forwarded = False
                if sub.args:
                    first = sub.args[0]
                    if isinstance(first, ast.Name) \
                            and first.id == argv_param:
                        forwarded = True
                    elif isinstance(first, ast.Starred) \
                            and isinstance(first.value, ast.Name) \
                            and first.value.id == argv_param:
                        forwarded = True
                if not forwarded:
                    for word in sub.keywords:
                        if word.arg == "args" \
                                and isinstance(word.value, ast.Name) \
                                and word.value.id == argv_param:
                            forwarded = True
                if not forwarded:
                    continue
                env_key = self.kwarg(sub, "env")
                if env_key is None:
                    specs.append(("none", None, None))
                elif isinstance(env_key, ast.Name):
                    if env_key.id in kwonly:
                        pos = None
                    elif env_key.id in all_pos:
                        pos = all_pos.index(env_key.id)
                    else:
                        pos = None
                    specs.append(("param", env_key.id, pos))
                else:
                    specs.append(("const", env_key, None))
            if not specs:
                continue
            kinds = {spec[0] for spec in specs}
            if len(specs) != 1 and (
                    kinds != {"param"}
                    or len({spec[1] for spec in specs}) != 1):
                # Several distinct env shapes: leave the runner
                # unrecorded (documented boundary above).
                continue
            if len(specs) == 1:
                spec = specs[0]
            else:
                spec = ("param", specs[0][1], specs[0][2])
            record = (argv_param,) + spec + (had_self,)
            if node.name in runners and runners[node.name] != record:
                # Same name, different shapes: drop both (a wrong
                # env map misleads; the helper rows still cover).
                del runners[node.name]
            else:
                runners.setdefault(node.name, record)
        return runners

    def _runner_env(self, node, name, bound):
        """The env expression for a runner call site (None inherits)."""
        _, kind, detail, pos, had_self = self.runners[name]
        if kind == "const":
            return detail
        if kind == "none":
            return None
        shift = 1 if bound and had_self else 0
        if pos is not None:
            at = pos - shift
            if 0 <= at < len(node.args):
                return node.args[at]
        return self.kwarg(node, detail)

    def _const_edged(self, const):
        """Whether a `const` piece reaches a reviewable target.

        Mirrors the collect-side resolution exactly (same
        arguments): a real file or an ambiguity pin counts, while
        unresolving, generated and skipped pieces leave the call
        to row.
        """
        target = resolve_script_edge(const, self.rel)
        return target is not None \
            and not target.startswith(("GENERATED:", "SKIP:"))

    def _runner_call(self, node):
        """(argv_list, env_expr) for a same-file runner call.

        Matches `self.NAME`/`cls.NAME`/bare `NAME` with a list
        first argument; anything else (dynamic argv, `Class.NAME`,
        foreign receivers) stays silent here and stays covered by
        the runner's own helper rows.
        """
        if not node.args:
            return None
        func = node.func
        name = None
        bound = False
        if isinstance(func, ast.Attribute) \
                and isinstance(func.value, ast.Name) \
                and func.value.id in ("self", "cls"):
            name, bound = func.attr, True
        elif isinstance(func, ast.Name):
            name = func.id
        if name is None or name not in self.runners:
            return None
        first = node.args[0]
        if not isinstance(first, (ast.List, ast.Tuple)):
            return None
        return first, self._runner_env(node, name, bound)

    def add(self, node, construct, program="-", env="-", scope=None):
        self.sites.append({
            "file": self.rel, "scope": scope or self.scope(),
            "line": node.lineno, "col": node.col_offset,
            "construct": construct,
            "program": norm_expr(program, 100),
            "env": norm_expr(env, 160),
        })

    def seg(self, node):
        try:
            return ast.get_source_segment(self.text, node)
        except Exception:
            return None

    def is_interpreter(self, node):
        """Whether argv[0] executes its script argument (python/sh)."""
        const = self.const_str(node)
        if const is not None:
            return os.path.basename(const) in (
                "python3", "sh", "bash", "env")
        if isinstance(node, ast.Attribute) and node.attr == "executable" \
                and isinstance(node.value, ast.Name) \
                and node.value.id == "sys":
            return True
        return False

    def const_str(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    def _argv0_word(self, node):
        """argv[0] as a static word (literal or binding), or None."""
        const = self.const_str(node)
        if const is not None:
            return const
        if isinstance(node, ast.Name):
            if node.id in self.const_paths:
                return self.const_paths[node.id]
            key = (self.scope(), node.id)
            if key in self.local_paths:
                return self.local_paths[key]
        return self.eval_const_path(node)

    def is_python(self, node):
        """Whether argv[0] is a Python interpreter (not sh)."""
        const = self._argv0_word(node)
        if const is not None:
            return os.path.basename(const).startswith("python")
        return isinstance(node, ast.Attribute) \
            and node.attr == "executable" \
            and isinstance(node.value, ast.Name) \
            and node.value.id == "sys"

    def is_shell(self, node):
        """Whether argv[0] is sh/bash (for -c body handling)."""
        const = self._argv0_word(node)
        return const is not None and os.path.basename(const) in (
            "sh", "bash")

    def _flush_env_scrub(self, node, arg, dash_i, unset, override):
        """Row for an `env -i` / `env -u` scrub (or LLVM override)."""
        program = self.const_str(arg)
        if program is None:
            program = self.seg(arg)
        if dash_i:
            self.add(node, "py-env-i", program)
        elif unset:
            self.add(node, "py-env-u-llvm", program)
        elif override:
            self.add(node, "py-env-llvm", program)

    def _argv_wrapper_row(self, node, argv, env):
        """Rows for wrapper-headed argv (`sudo`, runners, `env`).

        `env` is the environment expression (None inherits); the
        caller maps it through runner parameters when forwarded.
        """
        words = []
        for elt in argv:
            word = self._argv0_word(elt)
            words.append(word if word is not None else "\x00")
        head, rest = sh_effective_command(words, {})
        if head is None:
            return
        base = os.path.basename(head)
        if base in SH_WRAPPERS:
            shown = ["?" if word == "\x00" else word for word in rest]
            self.add(node, "py-" + base, " ".join(shown)[:100])
            return
        if base not in RUNNER_PREFIXES:
            # `xargs`/`find` with a dynamic command are rare enough
            # to stay a documented boundary (no in-tree case).
            return
        # A runner whose child is dynamic (`timeout 5 *args`):
        # the grandchild is invisible, like any computed program.
        # Skip the runner's own operands (timeout's duration,
        # flock's lock word, `-n/-o` values) first.
        start = len(words) - len(rest)
        pos = start
        skip_value = False
        skipped_operand = False
        while pos < len(words):
            word = words[pos]
            if skip_value:
                skip_value = False
                pos += 1
                continue
            if word.startswith("-") and word != "\x00":
                if word in ("-n", "-o", "-p", "-c", "-k", "--signal",
                            "--kill-after"):
                    skip_value = True
                pos += 1
                continue
            if not skipped_operand and base in (
                    "timeout", "flock", "taskset", "chrt"):
                skipped_operand = True
                pos += 1
                continue
            if word == "\x00":
                self.add(node, "run-dynamic", self.seg(argv[pos]),
                         self.env_use(env))
            return

    def _emit_sh_text(self, node, text, func):
        """Classify shell text through the shell classifier."""
        body_vars = {}
        numbered = list(enumerate(text.splitlines(),
                                  start=node.lineno))
        for _, raw in numbered:
            sh_sudo_assign(strip_sh_comment(raw), body_vars)
        rows = []
        file_edges = []
        for entry, _, original in sh_stitch_lines(numbered, set()):
            sh_classify_text(self.rel, entry, func,
                             strip_sh_comment_joint(original),
                             body_vars, rows, file_edges)
        for _, _, construct, program, env in rows:
            self.add(node, construct, program, env, scope=func)
        for target in file_edges:
            self.edges.append(("path", target))

    def _sh_c_body(self, node, arg, env):
        """An `sh -c` body is shell code: classify it as such.

        Same machinery as shell sources (sudo/env/scrub rows, script
        edges, LLVM-stripping checks), scoped `:sh-c`; body-local
        $SUDO vars only (inherited shell vars don't cross `sh -c`).
        `env` threads through from the (possibly runner-mapped) call.
        """
        text = self.resolve_body_text(arg)
        if text is None:
            self.add(node, "run-dynamic", self.seg(arg),
                     self.env_use(env))
            return
        if text.endswith((".py", ".sh")) and not re.search(r"\s", text):
            # A bare script body (`sh -c "x.sh"`) executes that
            # script: the position-loop edge it used to get.
            self.edges.append(("const", text))
        self._emit_sh_text(node, text, self.scope() + ":sh-c")

    def resolve_body_text(self, arg):
        """Best-effort static text of a `-c`/`-m` argument.

        Literals directly, else const evaluation, else the module
        and local binding tables (locals hold function-level `-c`
        bodies like custody's `script`). None when unresolvable.
        """
        const = self.const_str(arg)
        if const is not None:
            return const
        if isinstance(arg, ast.Name):
            # Local first (shadowing-correct); module/class consts
            # otherwise. Cross-scope collisions never resolve.
            key = (self.scope(), arg.id)
            if key in self.local_paths:
                return self.local_paths[key]
        resolved = self.eval_const_path(arg)
        if resolved is not None:
            return resolved
        if isinstance(arg, ast.Name) and arg.id in self.const_paths:
            return self.const_paths[arg.id]
        return None

    def _seed_env_names(self, node, stack):
        """Pre-pass: names/attrs passed as env= are env-connected.

        Bindings for candidates record precise shapes; params seed
        opaque at def time (a rebind overwrites, a branchy rebind
        merges). Non-candidates stay untracked: their pops and dels
        are data operations, not env surgery.
        """
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.ClassDef)):
                self._seed_env_names(child, stack + [child.name])
                continue
            if isinstance(child, ast.Call):
                scope = ".".join(stack) if stack else "<module>"
                for word in child.keywords:
                    if word.arg != "env":
                        continue
                    if isinstance(word.value, ast.Name):
                        self.env_candidates.add((scope, word.value.id))
                    else:
                        dotted = self._dotted(word.value)
                        if dotted is not None:
                            self.env_attr_candidates.add(dotted)
            self._seed_env_names(child, stack)

    @staticmethod
    def _dotted(node):
        """Dotted path for an attribute chain, or None."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(node.id)
        parts.reverse()
        return ".".join(parts)

    @staticmethod
    def _is_environ(node):
        return isinstance(node, ast.Attribute) \
            and node.attr == "environ" \
            and isinstance(node.value, ast.Name) \
            and node.value.id == "os"

    def env_shape_of(self, node):
        """(base, llvm) for an env-dict expression, or None.

        Base: inherit (os.environ-derived), rebuilt (fresh dict) or
        opaque. Llvm: ok/no/unknown (LLVM_PROFILE_FILE survives?).
        """
        if node is None:
            return None
        if isinstance(node, ast.Constant) and node.value is None:
            # subprocess env=None inherits.
            return ("inherit", "ok")
        if self._is_environ(node):
            return ("inherit", "ok")
        if isinstance(node, ast.Dict):
            base = "rebuilt"
            llvm = "no"
            for key, value in zip(node.keys, node.values):
                if key is None:
                    # `**unpack`, in order (later wins).
                    if self._is_environ(value):
                        base = "inherit"
                        llvm = "ok"
                    else:
                        llvm = "unknown"
                    continue
                if not (isinstance(key, ast.Constant)
                        and isinstance(key.value, str)):
                    llvm = "unknown"
                    continue
                if key.value == LLVM:
                    if isinstance(value, ast.Constant) \
                            and value.value is None:
                        llvm = "no"
                    else:
                        llvm = "ok"
            return (base, llvm)
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "copy" \
                    and self._is_environ(func.value) \
                    and not node.args and not node.keywords:
                return ("inherit", "ok")
            if isinstance(func, ast.Name) and func.id == "dict" \
                    and len(node.args) == 1 \
                    and self._is_environ(node.args[0]):
                # dict(os.environ, K=V, ...): inherit + literal tweaks.
                llvm = "ok"
                for word in node.keywords:
                    if word.arg == LLVM:
                        if isinstance(word.value, ast.Constant) \
                                and word.value.value is None:
                            llvm = "no"
                        else:
                            llvm = "ok"
                    elif word.arg is None:
                        llvm = "unknown"
                return ("inherit", llvm)
            return ("opaque", "unknown")
        if isinstance(node, ast.Name):
            shape = self.env_shapes.get((self.scope(), node.id))
            if shape is None:
                shape = self.env_shapes.get(("<module>", node.id))
            if shape is not None:
                return (shape[0], shape[1])
            return ("opaque", "unknown")
        return ("opaque", "unknown")

    def env_use(self, node):
        """`<expr> => <base>/<llvm>` for an env= use site."""
        shape = self.env_shape_of(node)
        text = self.seg(node)
        if shape is None or text is None:
            return text
        return f"{text} => {shape[0]}/{shape[1]}"

    def _env_target(self, node):
        """The (scope, name) an env-dict mutation hits, or None.

        Scope-keyed names plus a module fallback (read-only globals);
        `global`-declared writes are a documented blind spot.
        """
        if isinstance(node, ast.Name):
            key = (self.scope(), node.id)
            if key in self.env_shapes:
                return key
            module_key = ("<module>", node.id)
            if module_key in self.env_shapes:
                return module_key
        return None

    def _env_attr_target(self, node):
        """Whether a mutation target is a tracked attribute dict.

        Only attributes passed as env= somewhere (self.env and kin);
        they stay opaque (cross-method flow is unknowable) but
        deletions still pin rows (removal is removal). os.environ
        itself keeps its dedicated constructs.
        """
        if self._is_environ(node):
            return False
        dotted = self._dotted(node)
        return dotted is not None and dotted in self.env_attr_candidates

    def _env_subscript_store(self, node, target):
        """`X[K] = V` on an env-dict: rows and llvm fate."""
        key = self._env_target(target.value)
        attr = key is None and self._env_attr_target(target.value)
        if key is None and not attr:
            return
        name = self.const_str(target.slice)
        nulled = isinstance(node.value, ast.Constant) \
            and node.value.value is None
        if name == LLVM:
            if nulled:
                self.add(node, "env-del-llvm", self.seg(node))
            if key is not None:
                self._env_set_llvm(key, "no" if nulled else "ok")
        elif name is None:
            # A dynamic key with None may remove LLVM; a value can
            # only add it (an ok stays ok).
            if nulled:
                self.add(node, "env-del-dynamic", self.seg(node))
                if key is not None:
                    self._env_set_llvm(key, "unknown")
            elif key is not None and self.env_shapes[key][1] == "no":
                self._env_set_llvm(key, "unknown")

    def _env_method_call(self, node, dotted, attr):
        """`X.pop/clear/update/setdefault` on an env-dict."""
        func = node.func
        target = func.value if isinstance(func, ast.Attribute) else None
        if target is None:
            return
        if isinstance(target, ast.Name) and target.id == "dict":
            # Unbound `dict.pop(d, k)` form: untracked (boundary).
            return
        key = self._env_target(target)
        attr_target = key is None and self._env_attr_target(target)
        if key is None and not attr_target:
            return
        if attr == "clear":
            self.add(node, "env-clear", self.seg(node))
            if key is not None:
                self._env_set_llvm(key, "no")
        elif attr == "pop" and node.args:
            name = self.const_str(node.args[0])
            if name == LLVM:
                self.add(node, "env-del-llvm", self.seg(node))
                if key is not None:
                    self._env_set_llvm(key, "no")
            elif name is None:
                self.add(node, "env-del-dynamic", self.seg(node))
                if key is not None:
                    self._env_set_llvm(key, "unknown")
        elif attr == "update" and key is not None \
                and (node.args or node.keywords):
            nulled = False
            if node.args:
                other = node.args[0]
                if self._is_environ(other):
                    self._env_set(key, "inherit", "ok")
                elif isinstance(other, ast.Dict):
                    nulled = self._env_merge_dict(key, other)
                else:
                    self._env_set_llvm(key, "unknown")
            for word in node.keywords:
                if word.arg == LLVM:
                    if isinstance(word.value, ast.Constant) \
                            and word.value.value is None:
                        self._env_set_llvm(key, "no")
                        nulled = True
                    else:
                        self._env_set_llvm(key, "ok")
                elif word.arg is None:
                    self._env_set_llvm(key, "unknown")
            if nulled:
                self.add(node, "env-del-llvm", self.seg(node))
        elif attr == "setdefault" and len(node.args) >= 2 \
                and key is not None:
            name = self.const_str(node.args[0])
            value = node.args[1]
            if name == LLVM and not (
                    isinstance(value, ast.Constant)
                    and value.value is None):
                # setdefault never removes; a real default heals.
                self._env_set_llvm(key, "ok")
            elif name is None:
                self._env_set_llvm(key, "unknown")

    def const_strs(self, node):
        """All constant strings under an argument (lists included)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value
        elif isinstance(node, (ast.List, ast.Tuple)):
            for elt in node.elts:
                yield from self.const_strs(elt)
        elif isinstance(node, ast.JoinedStr):
            return
        elif isinstance(node, ast.BinOp):
            yield from self.const_strs(node.left)
            yield from self.const_strs(node.right)
        elif isinstance(node, ast.Call):
            # Path-building calls hide constant pieces the way joins
            # do (`str(root / "s/x.sh")` still names x.sh): see
            # through them so dynamic-argv suffixes edge. Only the
            # path operands count (`str(x, "utf-8")` decodes x; the
            # encoding name is not a path piece).
            func = node.func
            if isinstance(func, ast.Name) and func.id == "Path" \
                    and node.args and not node.keywords:
                for arg in node.args:
                    yield from self.const_strs(arg)
            elif isinstance(func, ast.Name) \
                    and func.id in ("str", "fspath") and node.args:
                yield from self.const_strs(node.args[0])
            else:
                dotted, attr = self.call_name(node)
                if dotted in ("os.fspath", "os.path.join",
                              "path.join") \
                        and node.args and not node.keywords:
                    for arg in node.args:
                        yield from self.const_strs(arg)
                elif attr == "joinpath" \
                        and isinstance(func, ast.Attribute) \
                        and node.args and not node.keywords:
                    yield from self.const_strs(func.value)
                    for arg in node.args:
                        yield from self.const_strs(arg)

    def first_arg_str(self, node):
        """A constant program path from the first positional argument."""
        if not node.args:
            return None
        first = node.args[0]
        hit = self.const_str(first)
        if hit is not None:
            return hit
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            return self.const_str(first.elts[0])
        return None

    def visit_Import(self, node):
        for alias in node.names:
            self.imports.append((alias.name, node.lineno))
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            self.imports.append((node.module, node.lineno))
            if node.module == "subprocess":
                for alias in node.names:
                    self.subprocess_names.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self.stack.append(node.name)
        self.class_depth += 1
        self.generic_visit(node)
        self.class_depth -= 1
        self.stack.pop()

    def visit_FunctionDef(self, node):
        self.visit_function(node)

    def visit_AsyncFunctionDef(self, node):
        self.visit_function(node)

    def visit_function(self, node):
        self.stack.append(node.name)
        scope = self.scope()
        args = node.args
        params = list(args.posonlyargs) + list(args.args) \
            + list(args.kwonlyargs)
        if args.vararg is not None:
            params.append(args.vararg)
        if args.kwarg is not None:
            params.append(args.kwarg)
        for param in params:
            if (scope, param.arg) in self.env_candidates:
                self.env_shapes[(scope, param.arg)] = [
                    "opaque", "unknown"]
                self.env_param_seeds.add((scope, param.arg))
        self.generic_visit(node)
        self.stack.pop()

    def _visit_branched(self, node):
        self._branch_depth += 1
        self.generic_visit(node)
        self._branch_depth -= 1

    def visit_If(self, node):
        self._visit_branched(node)

    def visit_While(self, node):
        self._visit_branched(node)

    def visit_For(self, node):
        self._visit_branched(node)

    def visit_AsyncFor(self, node):
        self._visit_branched(node)

    def visit_Try(self, node):
        self._visit_branched(node)

    def visit_Match(self, node):
        self._visit_branched(node)

    if hasattr(ast, "TryStar"):
        def visit_TryStar(self, node):
            self._visit_branched(node)

    def visit_Assign(self, node):
        # NAME = <path join> constants for program pinning: module
        # level, class level (`STRICT = ...` in a class body) and
        # instance attributes (`self.X = ...`).
        if len(node.targets) == 1:
            target = node.targets[0]
            keys = []
            if isinstance(target, ast.Name) and len(self.stack) == 0:
                keys = [target.id]
            elif isinstance(target, ast.Name) and self.class_depth > 0 \
                    and len(self.stack) == self.class_depth:
                # Class-body attribute: Class.X, self.X, cls.X.
                keys = [target.id, "self." + target.id]
            elif isinstance(target, ast.Attribute) and isinstance(
                    target.value, ast.Name) \
                    and target.value.id in ("self", "cls"):
                keys = ["self." + target.attr]
            if keys:
                resolved = self.eval_const_path(node.value)
                if resolved is not None:
                    for key in keys:
                        self.const_paths[key] = resolved
            elif isinstance(target, ast.Name):
                # Method-local path: scope-keyed (a bare-name table
                # would cross-wire same-named locals across
                # functions); edges only, the program column keeps
                # the expression.
                resolved = self.eval_const_path(node.value)
                if resolved is not None:
                    self.local_paths[(self.scope(), target.id)] = resolved
            if isinstance(target, ast.Subscript):
                self._env_subscript_store(node, target)
            self._env_bind(target, node.value)
        self.generic_visit(node)

    def _env_bind(self, target, value):
        """Record an env-dict binding, or poison aliases to opaque.

        Only candidates (names passed as env= in this scope, or
        module names used so anywhere) bind; the rest are data.
        Rebinds merge (branches bind twice); a branchy rebind of a
        param merges too, a straight-line one overwrites.
        """
        if not isinstance(target, ast.Name) or value is None:
            return
        if self.class_depth > 0 and len(self.stack) == self.class_depth:
            # Class-body attributes read only via Class.X/self.X
            # (opaque there); no bare-name use can see them.
            return
        key = (self.scope(), target.id)
        if isinstance(value, ast.Name):
            sources = [(self.scope(), value.id),
                       ("<module>", value.id)]
            if key not in self.env_candidates and not any(
                    source in self.env_shapes for source in sources):
                return
            self.env_shapes[key] = ["opaque", "unknown"]
            self.env_param_seeds.discard(key)
            for extra in sources:
                if extra in self.env_shapes:
                    self.env_shapes[extra] = ["opaque", "unknown"]
            return
        if key not in self.env_candidates and not (
                self.scope() == "<module>"
                and target.id in self.module_env_names):
            return
        shape = self.env_shape_of(value)
        if shape is None:
            return
        if self._branch_depth == 0:
            # Straight-line last-wins (a rebind kills params and
            # earlier bindings, including ones from taken branches).
            self.env_shapes[key] = [shape[0], shape[1]]
            self.env_param_seeds.discard(key)
        elif key in self.env_shapes:
            old = self.env_shapes[key]
            base = old[0] if old[0] == shape[0] else "opaque"
            llvm = old[1] if old[1] == shape[1] else "unknown"
            self.env_shapes[key] = [base, llvm]
        else:
            self.env_shapes[key] = [shape[0], shape[1]]

    def _env_set(self, key, base, llvm):
        """Apply a mutation: exact straight-line, merged in branches."""
        if self._branch_depth == 0:
            self.env_shapes[key] = [base, llvm]
            return
        old = self.env_shapes[key]
        self.env_shapes[key] = [
            old[0] if old[0] == base else "opaque",
            old[1] if old[1] == llvm else "unknown",
        ]

    def _env_set_llvm(self, key, llvm):
        """Apply an llvm-only mutation, keeping the base."""
        self._env_set(key, self.env_shapes[key][0], llvm)

    def _env_merge_dict(self, key, other):
        """Merge a dict literal into a tracked env; True if nulled."""
        nulled = False
        for sub, value in zip(other.keys, other.values):
            if sub is None and not self._is_environ(value):
                self._env_set_llvm(key, "unknown")
            elif isinstance(sub, ast.Constant) and sub.value == LLVM:
                if isinstance(value, ast.Constant) \
                        and value.value is None:
                    self._env_set_llvm(key, "no")
                    nulled = True
                else:
                    self._env_set_llvm(key, "ok")
            elif sub is None:
                self._env_set(key, "inherit", "ok")
            elif not isinstance(sub, ast.Constant):
                self._env_set_llvm(key, "unknown")
        return nulled

    def visit_AugAssign(self, node):
        if isinstance(node.op, ast.BitOr) \
                and isinstance(node.target, ast.Name):
            key = self._env_target(node.target)
            if key is not None:
                if isinstance(node.value, ast.Dict):
                    if self._env_merge_dict(key, node.value):
                        self.add(node, "env-del-llvm", self.seg(node))
                else:
                    self._env_set_llvm(key, "unknown")
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        keys = []
        if isinstance(node.target, ast.Name) and len(self.stack) == 0 \
                and node.value is not None:
            keys = [node.target.id]
        elif isinstance(node.target, ast.Name) and self.class_depth > 0 \
                and len(self.stack) == self.class_depth \
                and node.value is not None:
            keys = [node.target.id, "self." + node.target.id]
        elif isinstance(node.target, ast.Attribute) \
                and isinstance(node.target.value, ast.Name) \
                and node.target.value.id in ("self", "cls") \
                and node.value is not None:
            keys = ["self." + node.target.attr]
        for key in keys:
            resolved = self.eval_const_path(node.value)
            if resolved is not None:
                self.const_paths[key] = resolved
        if len(keys) == 1 and isinstance(node.target, ast.Name):
            self._env_bind(node.target, node.value)
        self.generic_visit(node)

    def eval_const_path(self, node):
        """Resolve ROOT/"a"/"b" and Path(__file__)-relative joins."""
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Bare-string consts propagate through names (`X = "a.py"`);
            # direct literals never reach this (the positions loop
            # keeps them on the silent `const` edge kind).
            return node.value
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "str" and len(node.args) == 1:
            return self.eval_const_path(node.args[0])
        if isinstance(node, ast.Attribute) and isinstance(node.value,
                                                           ast.Name) \
                and node.value.id in ("self", "cls"):
            return self.const_paths.get("self." + node.attr)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            base = self.eval_const_path(node.left)
            seg = self.const_str(node.right)
            if base is not None and seg is not None:
                return base + "/" + seg
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            # "a" + NAME with both sides const (folds left-assoc).
            left = self.eval_const_path(node.left)
            right = self.eval_const_path(node.right)
            if left is not None and right is not None:
                return left + right
            return None
        if isinstance(node, ast.JoinedStr):
            # f-string: every piece const-resolvable, else None. Only
            # plain `{name}` holes (no conversions/specs/nesting).
            parts = []
            for value in node.values:
                if isinstance(value, ast.Constant) \
                        and isinstance(value.value, str):
                    parts.append(value.value)
                elif isinstance(value, ast.FormattedValue) \
                        and value.conversion == -1 \
                        and value.format_spec is None:
                    piece = self.eval_const_path(value.value)
                    if piece is None:
                        return None
                    parts.append(piece)
                else:
                    return None
            return "".join(parts)
        if isinstance(node, ast.Name):
            if node.id in ("ROOT", "REPOSITORY", "ROOT2"):
                return "."
            return self.const_paths.get(node.id)
        if isinstance(node, ast.Call):
            func = node.func
            # Path(__file__).parents[N] / ... or Path(x).parent / ...
            if isinstance(func, ast.Attribute) and func.attr in ("parent",):
                return self.eval_const_path(func.value)
            dotted, _ = self.call_name(node)
            if dotted in ("os.path.join", "path.join") and node.args \
                    and not node.keywords:
                parts = [self.eval_const_path(arg) for arg in node.args]
                if all(part is not None for part in parts):
                    out = parts[0]
                    for part in parts[1:]:
                        if part.startswith("/"):
                            out = part
                        else:
                            out = out + "/" + part
                    return out
            return None
        if isinstance(node, ast.Subscript):
            # Path(__file__).parents[N]
            target = node.value
            if isinstance(target, ast.Attribute) and target.attr == "parents" \
                    and isinstance(target.value, ast.Call):
                me = Path(self.rel)
                depth = 2
                sl = node.slice
                if isinstance(sl, ast.Constant) and isinstance(sl.value, int):
                    depth = sl.value
                try:
                    base = me.parents[depth]
                except IndexError:
                    return None
                return "." if str(base) == "." else str(base)
            return None
        if isinstance(node, ast.Attribute):
            if node.attr == "parent":
                return self.eval_const_path(node.value)
            if isinstance(node.value, ast.Name) \
                    and node.value.id in ("self", "cls"):
                return self.const_paths.get("self." + node.attr)
            return None
        return None

    def call_name(self, node):
        """(dotted name, attr) for a Call func, e.g. os.environ.clear."""
        func = node.func
        parts = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if isinstance(func, ast.Name):
            parts.append(func.id)
            parts.reverse()
            return ".".join(parts), parts[-1]
        return None, None

    def kwarg(self, node, name):
        for word in node.keywords:
            if word.arg == name:
                return word.value
        return None

    def _process_argv(self, node, argv, env):
        """Wrapper rows, script edges and dynamic rows for one argv.

        Shared by direct subprocess calls and same-file runner
        forwarding (`self.command([...])`): `node` carries the call
        for line numbers and the `shell` flag, `env` is the
        environment expression (the call's `env=` keyword, mapped
        through the runner's parameter, or None to inherit).
        """
        positions = []
        if argv:
            self._argv_wrapper_row(node, argv, env)
            if self.is_interpreter(argv[0]):
                # The interpreter itself never needs an edge
                # (python/sh are not instrumented); the script
                # past flags is the program position. A `-c` body
                # is inline code, not a path: silent when it
                # cannot spawn, pinned otherwise. A `-m` module
                # resolves like an import. `env` chains unwrap
                # one level (`env FOO=1 sh -c ...`).
                saw_c = False
                saw_m = False
                shell_c = False
                env_dash_i = False
                env_unset_llvm = False
                env_llvm_override = False
                env_unset_pending = False
                env_split_pending = False
                python = self.is_python(argv[0])
                shell = self.is_shell(argv[0])
                head = self._argv0_word(argv[0])
                head_env = head is not None \
                    and os.path.basename(head) == "env"
                for arg in argv[1:]:
                    const = self.const_str(arg)
                    if env_unset_pending:
                        # The value word of `env -u VAR` (a
                        # dynamic name may be LLVM).
                        env_unset_pending = False
                        if const is None or const == LLVM:
                            env_unset_llvm = True
                        continue
                    if env_split_pending:
                        # The value of `env -S`: a shell-quoted
                        # command line; classify it as shell.
                        env_split_pending = False
                        value = self._argv0_word(arg)
                        if value is None:
                            self.add(
                                node, "run-dynamic", self.seg(arg),
                                self.env_use(env))
                        else:
                            self._emit_sh_text(node, value,
                                               self.scope())
                        continue
                    if const is not None and (
                            const.startswith("-")
                            or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                        const)):
                        if python and const == "-c":
                            saw_c = True
                        elif python and const == "-m":
                            saw_m = True
                        elif shell and const == "-c":
                            shell_c = True
                        elif head_env and const == "-i":
                            env_dash_i = True
                        elif head_env and const == "-u":
                            env_unset_pending = True
                        elif head_env and const.startswith("-u") \
                                and const[2:] == LLVM:
                            env_unset_llvm = True
                        elif head_env and const == "-S":
                            env_split_pending = True
                        elif head_env and const.startswith("-S") \
                                and len(const) > 2:
                            self._emit_sh_text(node, const[2:],
                                               self.scope())
                        elif head_env and const.startswith(
                                LLVM + "="):
                            env_llvm_override = True
                        continue
                    word = self._argv0_word(arg)
                    if head_env and word is not None \
                            and os.path.basename(word) in (
                                "python3", "sh", "bash", "env"):
                        self._flush_env_scrub(
                            node, arg, env_dash_i, env_unset_llvm,
                            env_llvm_override)
                        env_dash_i = False
                        env_unset_llvm = False
                        env_llvm_override = False
                        # `env` chains to the real interpreter
                        # (possibly through another `env`).
                        python = self.is_python(arg)
                        shell = self.is_shell(arg)
                        head_env = os.path.basename(word) == "env"
                        continue
                    if head_env and (env_dash_i or env_unset_llvm
                                     or env_llvm_override):
                        self._flush_env_scrub(
                            node, arg, env_dash_i, env_unset_llvm,
                            env_llvm_override)
                    if saw_c:
                        body = self.resolve_body_text(arg)
                        if body is not None and not \
                                CODE_SPAWN_RE.search(body):
                            break
                        self.add(node, "run-dynamic", self.seg(arg),
                                 self.env_use(env))
                        break
                    if saw_m:
                        module = self.resolve_body_text(arg)
                        if module is not None and re.fullmatch(
                                r"[A-Za-z_][A-Za-z0-9_.]*", module):
                            self.imports.append((module, node.lineno))
                        else:
                            self.add(node, "run-dynamic", self.seg(arg),
                                     self.env_use(env))
                        break
                    if shell_c:
                        # A `-c` body is code, not a program
                        # position: classify it, don't edge it.
                        self._sh_c_body(node, arg, env)
                        break
                    positions.append(arg)
                    break
            else:
                positions.append(argv[0])
        shell_kw = self.kwarg(node, "shell")
        shell_string = isinstance(shell_kw, ast.Constant) \
            and shell_kw.value is True and node.args \
            and not isinstance(node.args[0], (ast.List, ast.Tuple))
        for arg in positions:
            if shell_string and isinstance(arg, ast.Constant) \
                    and isinstance(arg.value, str):
                # `shell=True` with a command string: the string
                # is shell code (it may hide sudo/env -i).
                self._emit_sh_text(node, arg.value, self.scope())
            # Direct literals stay `const` (silent when they name
            # no script); only names/joins resolve to `path`.
            resolved = None if isinstance(arg, ast.Constant) \
                else self.eval_const_path(arg)
            if resolved is not None:
                self.edges.append(("path", resolved))
                continue
            if isinstance(arg, ast.Name):
                # Local and const edges both (superset; a shadow
                # must not drop the live target). No binding in
                # scope: the call needs a reviewed row.
                key = (self.scope(), arg.id)
                if key in self.local_paths:
                    self.edges.append(
                        ("path", self.local_paths[key]))
                if arg.id in self.const_paths:
                    self.edges.append(
                        ("path", self.const_paths[arg.id]))
                if key not in self.local_paths \
                        and arg.id not in self.const_paths:
                    self.add(node, "run-dynamic", self.seg(arg),
                             self.env_use(env))
                continue
            consts = [const for const in self.const_strs(arg)
                      if const.endswith((".py", ".sh"))]
            edged = False
            for const in consts:
                if re.search(r"\s", const):
                    # A shell command line (`shell=True`):
                    # program position inside it.
                    words = const.split()
                    head = os.path.basename(words[0]) \
                        if words else ""
                    if head in ("python3", "sh", "bash",
                                "env"):
                        rest = [word for word in words[1:]
                                if not word.startswith("-")]
                        if rest and rest[0].endswith(
                                (".py", ".sh")):
                            self.edges.append(("const", rest[0]))
                            edged = edged or self._const_edged(rest[0])
                    continue
                self.edges.append(("const", const))
                edged = edged or self._const_edged(const)
            if not edged and not isinstance(arg, ast.Constant):
                # No piece names a reviewable target (a generated
                # or missing script): the row pins the call like
                # any other computed program.
                self.add(node, "run-dynamic", self.seg(arg),
                         self.env_use(env))

    def visit_Call(self, node):
        dotted, attr = self.call_name(node)
        base = dotted.split(".")[0] if dotted else ""
        is_subprocess = (
            (base == "subprocess" and attr in PY_SPAWN_FUNCS)
            or (dotted in self.subprocess_names)
            or (base == "os" and attr in PY_SPAWN_FUNCS)
            or (base in ("asyncio",) and attr in PY_ASYNC_ENV_FUNCS)
        )
        if base == "os" and attr in ("system",):
            self.spawn = True
        if is_subprocess:
            self.spawn = True
            # Program-position edges: argv[0], plus the first script
            # past a leading interpreter (`-I`, `-S`, `-c` and VAR=
            # skipped). Later data args (`git add X.py`, suite names)
            # never execute. Dynamic joins contribute their constant
            # pieces (content-equivalent copies, e.g. fixture roots).
            argv = []
            if node.args and isinstance(node.args[0],
                                        (ast.List, ast.Tuple)):
                argv = list(node.args[0].elts)
            elif node.args:
                argv = [node.args[0]]
            self._process_argv(node, argv, self.kwarg(node, "env"))
        # subprocess-family with env=
        if (base == "subprocess" and attr in PY_SUBPROCESS_ENV_FUNCS) \
                or (dotted in self.subprocess_names
                    and attr in PY_SUBPROCESS_ENV_FUNCS):
            env = self.kwarg(node, "env")
            if env is not None:
                program = self.first_arg_str(node)
                if program is None:
                    program = self.seg(node.args[0]) if node.args else None
                    program = self.resolve_program_name(
                        node.args[0] if node.args else None, program)
                self.add(node, self.construct_for(attr), program,
                         self.env_use(env))
            preexec = self.kwarg(node, "preexec_fn")
            if preexec is not None:
                self.preexec_exprs.append((node.lineno, self.seg(preexec)))
                self.add(node, "preexec-fn", self.seg(preexec))
        if not is_subprocess:
            # Same-file runner forwarding (`self.command([...])`):
            # the list literal is argv (edges, wrapper and dynamic
            # rows like a direct call); the helper's own rows still
            # cover runners fed dynamic argv.
            forwarded = self._runner_call(node)
            if forwarded is not None:
                arg_node, env_expr = forwarded
                self.spawn = True
                self._process_argv(node, list(arg_node.elts), env_expr)
        # os.exec/system/spawn family
        if base == "os" and attr in PY_EXEC_ENV_FUNCS:
            env = node.args[2] if len(node.args) >= 3 else self.kwarg(
                node, "env")
            if env is not None:
                self.add(node, "exec-ve" if attr.startswith("exec")
                         else "posix-spawn-env", self.seg(node.args[0]),
                         self.env_use(env))
            else:
                self.add(node, "exec-ve" if attr.startswith("exec")
                         else "posix-spawn-env", self.seg(node.args[0]), "-")
        # asyncio subprocess with env=
        if base == "asyncio" and attr in PY_ASYNC_ENV_FUNCS:
            env = self.kwarg(node, "env")
            program = self.seg(node.args[0]) if node.args else None
            if env is not None:
                self.add(node, "async-exec-env", program,
                         self.env_use(env))
            else:
                self.add(node, "async-exec-env", program, "-")
        # os.environ mutations
        if dotted == "os.environ.clear":
            self.has_environ_clear = True
            self.add(node, "environ-clear")
        if dotted == "os.environ.pop" and node.args:
            key = self.const_str(node.args[0])
            if key == LLVM:
                self.add(node, "environ-del-llvm", key)
            elif key is None:
                self.add(node, "environ-del-dynamic",
                         self.seg(node.args[0]))
        # Env-dict method calls (pop/clear/update/setdefault).
        if attr in ("pop", "clear", "update", "setdefault") \
                and not (dotted or "").startswith("os.environ."):
            self._env_method_call(node, dotted, attr)
        # mock.patch.dict(os.environ, ..., clear=True)
        if attr == "dict" and dotted in (
                "mock.patch.dict", "unittest.mock.patch.dict"):
            clear = self.kwarg(node, "clear")
            target = self.seg(node.args[0]) if node.args else None
            is_environ = target is not None and "os.environ" in target
            if is_environ and isinstance(clear, ast.Constant) \
                    and clear.value is True:
                replacement = self.seg(node.args[1]) \
                    if len(node.args) >= 2 else None
                self.add(node, "mock-clear", "-", replacement)
        # runpy / importlib file loads (import edges, not spawns)
        if dotted in ("runpy.run_path", "runpy.run_file"):
            target = self.const_str(node.args[0]) if node.args else None
            if target is not None:
                self.imports.append(("__file__:" + target, node.lineno))
        if dotted == "importlib.util.spec_from_file_location" \
                and len(node.args) >= 2:
            target = self.const_str(node.args[1])
            if target is not None:
                self.imports.append(("__file__:" + target, node.lineno))
        self.generic_visit(node)

    def visit_Delete(self, node):
        for target in node.targets:
            if not isinstance(target, ast.Subscript):
                continue
            if self.seg(target.value) == "os.environ":
                key = self.const_str(target.slice)
                if key == LLVM:
                    self.add(node, "environ-del-llvm", key)
                elif key is None:
                    self.add(node, "environ-del-dynamic",
                             self.seg(target.slice))
                continue
            key = self._env_target(target.value)
            attr = key is None and self._env_attr_target(target.value)
            if key is None and not attr:
                continue
            name = self.const_str(target.slice)
            if name == LLVM:
                self.add(node, "env-del-llvm", self.seg(node))
                if key is not None:
                    self._env_set_llvm(key, "no")
            elif name is None:
                self.add(node, "env-del-dynamic", self.seg(node))
                if key is not None:
                    self._env_set_llvm(key, "unknown")
        self.generic_visit(node)

    def construct_for(self, attr):
        return {"run": "run-env", "Popen": "popen-env", "call": "call-env",
                "check_call": "check-call-env",
                "check_output": "check-output-env"}[attr]

    def resolve_program_name(self, node, fallback):
        """ConstPath-resolve a Name program to its repo path."""
        if isinstance(node, ast.Name) and node.id in self.const_paths:
            return self.const_paths[node.id] + " [const]"
        if isinstance(node, ast.Attribute) and isinstance(node.value,
                                                           ast.Name) \
                and node.value.id in ("self", "cls"):
            key = "self." + node.attr
            if key in self.const_paths:
                return self.const_paths[key] + " [const]"
        if isinstance(node, ast.Subscript) and isinstance(node.value,
                                                           ast.Name) \
                and node.value.id in self.const_paths:
            return self.const_paths[node.value.id] + " [const]"
        return fallback


def py_facts(rel, full):
    """Sites, spawn flag, imports, const paths for one Python file."""
    try:
        text = full.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    try:
        visitor = PyScope(rel, text)
    except SyntaxError:
        return {"error": "syntax"}
    visitor.visit(visitor.tree)
    return visitor


SH_FUNC_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{")
SH_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SH_WORD_SPLIT = re.compile(r"\s+")


def strip_sh_comment(line):
    """Cut a `#` comment (shell-exact).

    A `#` starts a comment only unquoted at a word start: the
    line start or after whitespace or `;`, `&`, `|`, `(`, `)`,
    `<` or `>` (verified against bash and dash, including the
    `case (`, `[[ ==` and `$((` corners). Anywhere else
    (`foo#bar`, `FOO=#bar`) it is literal text.
    """
    out = []
    quote = None
    idx = 0
    while idx < len(line):
        char = line[idx]
        if quote is None:
            if char in ("'", '"'):
                quote = char
            elif char == "#" and (
                    idx == 0 or line[idx - 1] in " \t;|&()<>"):
                break
            elif char == "\\" and idx + 1 < len(line):
                out.append(char)
                out.append(line[idx + 1])
                idx += 2
                continue
        elif char == quote:
            quote = None
        out.append(char)
        idx += 1
    return "".join(out)


def strip_sh_comment_joint(joint):
    """`strip_sh_comment` per line with quotes tracked across lines.

    A stitched line joins physical lines open inside a quote or
    span; a `#` on a later physical line is literal text when a
    quote opened earlier is still open (comment semantics are
    otherwise per physical line, exactly like the shell).
    """
    out_lines = []
    quote = None
    for pline in joint.split("\n"):
        if quote is None:
            stripped = strip_sh_comment(pline)
        else:
            stripped = pline
        out_lines.append(stripped)
        cursor = 0
        while cursor < len(stripped):
            char = stripped[cursor]
            if char == "\\" and quote != "'":
                cursor += 2
                continue
            if quote is None:
                if char in ("'", '"'):
                    quote = char
            elif char == quote:
                quote = None
            cursor += 1
    return "\n".join(out_lines)


def join_continuations(lines):
    """Join backslash-continued lines, keeping the start line number."""
    joined = []
    buf = ""
    start = 0
    for number, line in enumerate(lines, 1):
        stripped = line.rstrip("\n")
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            if not buf:
                start = number
            buf += stripped[:-1] + " "
        else:
            if buf:
                joined.append((start, buf + stripped))
                buf = ""
            else:
                joined.append((number, stripped))
    if buf:
        joined.append((start, buf))
    return joined


def _sh_array_ranges(text):
    """(start, end) ranges of `VAR=(...)` spans in `text`."""
    ranges = []
    consumed_until = 0
    for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*\+?=\(", text):
        if match.start() < consumed_until:
            continue
        depth = 0
        quote = None
        idx = match.end() - 1
        while idx < len(text):
            char = text[idx]
            if quote is not None:
                if char == quote:
                    quote = None
            elif char in ("'", '"'):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
            idx += 1
        if depth == 0:
            ranges.append((match.start(), idx + 1))
            consumed_until = idx + 1
    return ranges


# Span frames that run commands (their inner text classifies
# recursively) versus word frames (their text is word context,
# never commands, but still nests quotes and substitutions).
_SH_RECORD_SPANS = ("tick", "doll", "proc", "sub")


def sh_split_top(text):
    """(segments, substitutions, unbalanced, first_cut).

    Quote-aware split of shell text at `;`, `|`, `&` and
    newlines that sit at the top level (outside every quote and
    expansion; verified against bash: `;`/`|` inside `${...}`
    are literal text). `first_cut` is the separator character
    that ended the first segment (`;`, `|`, `&`, `)` or
    newline), or `None` when the text never split.
    Quotes, `$(...)`, backticks, `${...}`, `$((...))`,
    `<(...)`, `>(...)` and `(...)` nests track exactly, so
    separators inside them never split the outer text, and a
    `|` inside `"..."` never reads as a pipeline.
    `substitutions` holds the inner text of every outermost
    command span (backtick, `$(...)`, `<(...)`, `>(...)`,
    `(...)`) for recursive classification; nested spans
    resolve through that recursion. A `)` with no open span
    splits (a `case` pattern terminator). Array assignments
    are opaque ranges (their parens never open spans), and
    redirections stay inside their segment, so redirect
    targets never read as commands.

    `unbalanced` is true when the text ends inside a quote or
    span (a syntax error in a runnable script): the segments
    then fall back to the naive split and the substitutions
    to shallow span matches, a superset that never hides
    content; the caller reports the line as `sh-unbalanced`.
    """
    segments = []
    substitutions = []
    first_cut = None
    buf = []
    # Each frame is [kind, content_start, depth, record_open]:
    # `depth` counts parens inside `arith` only, `record_open`
    # is the record-span nesting when the frame opened (only
    # outermost record spans report; nested ones resolve
    # through recursion).
    stack = []
    record_depth = 0

    def flush(cut):
        nonlocal first_cut
        piece = "".join(buf).strip()
        if piece:
            if not segments:
                first_cut = cut
            segments.append(piece)
        del buf[:]

    def close_frame(idx):
        nonlocal record_depth
        frame = stack.pop()
        if frame[0] in _SH_RECORD_SPANS:
            record_depth -= 1
            inner = text[frame[1]:idx]
            if frame[3] == 0 and inner.strip():
                substitutions.append(inner)

    idx = 0
    while idx < len(text):
        char = text[idx]
        top = stack[-1][0] if stack else None
        if top in ("'", '"'):
            if char == "\\" and top == '"':
                buf.append(text[idx:idx + 2])
                idx += 2
                continue
            if char == top:
                stack.pop()
            elif top == '"' and char == "$" and \
                    text[idx + 1:idx + 2] == "(":
                if text[idx + 1:idx + 3] == "((":
                    # Only the `$(` is consumed; the second `(`
                    # re-enters below and bumps the depth to 2, so
                    # `$((a))` balances exactly.
                    stack.append(["arith", idx + 2, 1, record_depth])
                    idx += 2
                    buf.append(text[idx - 2:idx])
                    continue
                stack.append(["doll", idx + 2, 0, record_depth])
                record_depth += 1
                idx += 2
                buf.append(text[idx - 2:idx])
                continue
            elif top == '"' and char == "$" and \
                    text[idx + 1:idx + 2] == "{":
                stack.append(["brace", idx + 2, 0, record_depth])
                idx += 2
                buf.append(text[idx - 2:idx])
                continue
            elif top == '"' and char == "`":
                stack.append(["tick", idx + 1, 0, record_depth])
                record_depth += 1
            buf.append(char)
            idx += 1
            continue
        if top == "tick" and char == "`":
            # The backslash rule below already consumes every
            # escaped backtick as a pair, so one reaching here
            # always closes (backticks never nest).
            buf.append(char)
            close_frame(idx)
            idx += 1
            continue
        if char == "\\" and top != "'":
            buf.append(text[idx:idx + 2])
            idx += 2
            continue
        if char in ("'", '"'):
            stack.append([char, idx + 1, 0, record_depth])
            buf.append(char)
            idx += 1
            continue
        if char == "`" and top != "'":
            stack.append(["tick", idx + 1, 0, record_depth])
            record_depth += 1
            buf.append(char)
            idx += 1
            continue
        if char == "$" and top != "'" and \
                text[idx + 1:idx + 2] == "(":
            if text[idx + 1:idx + 3] == "((":
                # Only the `$(` is consumed; the second `(`
                # re-enters below and bumps the depth to 2, so
                # `$((a))` balances exactly.
                stack.append(["arith", idx + 2, 1, record_depth])
                buf.append(text[idx:idx + 2])
                idx += 2
                continue
            stack.append(["doll", idx + 2, 0, record_depth])
            record_depth += 1
            buf.append(text[idx:idx + 2])
            idx += 2
            continue
        if char == "$" and top != "'" and \
                text[idx + 1:idx + 2] == "{":
            stack.append(["brace", idx + 2, 0, record_depth])
            buf.append(text[idx:idx + 2])
            idx += 2
            continue
        if char == "(" and top not in ("'", '"', "brace",
                                         "arith", "array"):
            if top is None and re.search(
                    r"[A-Za-z_][A-Za-z0-9_]*\+?=$",
                    text[max(0, idx - 65):idx]):
                # An array assignment's parens group words, never
                # commands: spans and quotes inside still expand
                # (so they track), but separators and plain
                # parens stay literal.
                stack.append(["array", idx + 1, 0, record_depth])
            else:
                stack.append(["sub", idx + 1, 0, record_depth])
                record_depth += 1
            buf.append(char)
            idx += 1
            continue
        if char == "(" and top == "arith":
            stack[-1][2] += 1
            buf.append(char)
            idx += 1
            continue
        if char == ")" and top in ("doll", "proc", "sub"):
            buf.append(char)
            close_frame(idx)
            idx += 1
            continue
        if char == ")" and top == "array":
            stack.pop()
            buf.append(char)
            idx += 1
            continue
        if char == ")" and top == "arith":
            stack[-1][2] -= 1
            buf.append(char)
            if stack[-1][2] <= 0:
                stack.pop()
            idx += 1
            continue
        if char == ")" and top is None:
            # A `case` pattern terminator (or a stray): split.
            flush(")")
            idx += 1
            continue
        if char == "}" and top == "brace":
            stack.pop()
            buf.append(char)
            idx += 1
            continue
        if char in ("<", ">") and top not in ("'", '"') and \
                text[idx + 1:idx + 2] == "(":
            stack.append(["proc", idx + 2, 0, record_depth])
            record_depth += 1
            buf.append(text[idx:idx + 2])
            idx += 2
            continue
        if char in ";|&" and top is None:
            flush(char)
            idx += 1
            continue
        if char == "\n" and top is None:
            flush("\n")
            idx += 1
            continue
        buf.append(char)
        idx += 1
    if stack:
        naive = [seg.strip()
                 for seg in re.split(r"[;|&\n()]+", text)
                 if seg.strip()]
        shallow = (re.findall(r"\$\(([^()]*)\)", text)
                   + re.findall(r"`([^`]*)`", text)
                   + re.findall(r"<\(([^()]*)\)", text)
                   + re.findall(r">\(([^()]*)\)", text))
        return (naive, shallow, True, None)
    flush(None)
    return (segments, substitutions, False, first_cut)


def sh_command_words(text):
    """Split a command line into segments at shell separators.

    Quote- and expansion-aware (see `sh_split_top`):
    separators inside quotes and spans never split, so
    redirect targets, array elements and quoted text never
    read as commands. Every segment is a substring of the
    input (whitespace-trimmed), so callers can map segments
    back to line offsets.
    """
    segments, _, _, _ = sh_split_top(text)
    return segments


# A stitch joining more than this many physical lines is a
# pathology (an unclosed construct swallowing the file): emit
# it as-is (it then reports `sh-unbalanced`) and continue
# past it instead of swallowing further. Sized past the
# largest legitimate span in-tree (a ~690-line test array).
SH_STITCH_CAP = 2000

# Substitution nesting past this depth reports as
# `sh-unbalanced` instead of recursing (never a crash, never
# silence); runnable scripts nest an order of magnitude less.
SH_CLASSIFY_DEPTH_CAP = 50

# Words the shell consumes before the command (`if sudo ...`,
# `while read ...`, `{ grouped; }`, `! check`, `time -p run`):
# stripped so classification sees the real head. `case` is
# deliberately absent (its rest is a subject, not a command).
SH_STRIP_KEYWORDS = frozenset({
    "if", "then", "elif", "else", "while", "until", "for", "in",
    "do", "done", "fi", "esac", "function", "select", "coproc",
    "{", "}", "!", "time",
})


def sh_stitch_lines(joined, skip):
    """[(start, stripped, original)]: join lines open in spans.

    `joined` is `join_continuations` output; entries whose
    start is in `skip` (heredoc bodies) are dropped. Balance
    probes comment-free text (a backtick in a `#` comment must
    never stitch); a line ending inside a quote or span (a
    multi-line `$(...)`, a quoted `python3 -c` body, a heredoc
    inside a substitution) joins its following lines until the
    construct balances. `stripped` is the joint comment-free
    text, `original` the joint raw text (for quote-aware
    comment stripping at classification); rows on the joint
    text pin the opener's line number.
    """
    stitched = []
    entries = [(number, strip_sh_comment(raw), raw)
               for number, raw in joined if number not in skip]
    idx = 0
    while idx < len(entries):
        number, bare, raw = entries[idx]
        bare_buf = [bare]
        raw_buf = [raw]
        idx += 1
        while idx < len(entries):
            _, _, unbalanced, _ = sh_split_top("\n".join(bare_buf))
            if not unbalanced or len(bare_buf) >= SH_STITCH_CAP:
                break
            bare_buf.append(entries[idx][1])
            raw_buf.append(entries[idx][2])
            idx += 1
        stitched.append((number, "\n".join(bare_buf),
                         "\n".join(raw_buf)))
    return stitched


def sh_strip_keywords(words):
    """Words past shell keyword prefixes (`if`, `!`, `time -p`, ...)."""
    pos = 0
    while pos < len(words) and words[pos] in SH_STRIP_KEYWORDS:
        keyword = words[pos]
        pos += 1
        if keyword == "time":
            # `time`'s only flag (POSIX); anything else is the
            # command, even dash-led.
            while pos < len(words) and words[pos] == "-p":
                pos += 1
    return words[pos:]


def sh_classify_text(rel, number, func, text, sudo_vars, sites,
                     edges, _depth=0):
    """Classify shell text: segments plus substitution spans.

    Single-line `python3 -c` bodies mask first (their
    separators are Python, not shell); every `$(...)`,
    backtick, `<(...)`, `>(...)` and `(...)` span then
    classifies recursively with the opener's line number, so
    a `sudo` inside `$(...)` rows exactly like a top-level
    one. Edges append as raw targets (the top-level caller
    pairs them with `rel`), matching `sh_classify_segment`.
    Past the depth cap the text reports as `sh-unbalanced`
    instead of recursing.
    """
    if _depth > SH_CLASSIFY_DEPTH_CAP:
        sites.append((number, func, "sh-unbalanced",
                      text.strip()[:100].replace("\n", " "), "-"))
        return
    masked, line_bodies = sh_mask_py_c_line(text)
    segments, substitutions, unbalanced, first_cut = \
        sh_split_top(masked)
    if unbalanced:
        sites.append((number, func, "sh-unbalanced",
                      text.strip()[:100].replace("\n", " "), "-"))
    # A first segment cut by `)` is a `case` pattern, never a
    # command (no other valid shape puts a top-level `)` there):
    # skip it. A `|` cut may be a real pipeline, so `$V|...`
    # still rows (fail-closed).
    label = first_cut == ")"
    for pos, segment in enumerate(segments):
        if pos == 0 and label:
            continue
        # LLVM-stripping checks run per segment (not per line),
        # so `unset` inside a substitution span rows too: a
        # subshell that unsets the variable starves its own
        # instrumented children of the profile path.
        sh_llvm_stripped_checks(segment, number, func, sites)
        sh_classify_segment(rel, number, func, segment, sudo_vars,
                            sites, edges, _depth + 1)
    for body, active, word_start in line_bodies:
        # The body's first line can sit past the joint start (a
        # `-c` inside a stitched span); rows pin file lines.
        body_first = number + text.count("\n", 0, word_start)
        if active:
            sites.append((body_first + _sh_leading_newlines(body),
                          func, "sh-py-dynamic", body[:100], "-"))
            continue
        sh_python_c_body(rel, body_first, func, body, sites, edges)
    for inner in substitutions:
        if inner.strip():
            sh_classify_text(rel, number, func, inner, sudo_vars,
                             sites, edges, _depth + 1)


def sh_classify_eval(rel, number, func, arg_words, sudo_vars, sites,
                     edges, _depth=0):
    """`eval` runs its arguments as shell code: classify them.

    A constant argument recurses as shell; any `$` or backtick
    makes the code runtime-determined: a reviewable
    `sh-eval-dynamic` row, never silence.
    """
    arg = " ".join(arg_words)
    if "$" in arg or "`" in arg:
        sites.append((number, func, "sh-eval-dynamic",
                      arg.strip()[:100], "-"))
        return
    sh_classify_text(rel, number, func, sh_unquote(arg), sudo_vars,
                     sites, edges, _depth + 1)


def sh_words(segment):
    """Whitespace-split a segment, then split off `<`/`>` pieces."""
    words = []
    for word in SH_WORD_SPLIT.split(segment):
        words.extend(piece for piece in re.split(r"([<>])", word)
                     if piece)
    return words


def sh_cut_redirect(words):
    """Drop a trailing redirection (`> out`, `2>err`) from words."""
    for pos, word in enumerate(words):
        if word in (">", "<"):
            end = pos
            if end > 0 and re.match(r"^\\d+$", words[end - 1]):
                end -= 1
            return words[:end]
    return list(words)


def sh_unquote(word):
    """Shell quote-removal for a `-c` tail.

    Quotes pair off (an unclosed opener simply consumes itself,
    matching plain-word stripping); an escaped `$`/backtick
    becomes inert so `\\$X` never reads as dynamic.
    """
    out = []
    quote = None
    idx = 0
    text = word
    while idx < len(text):
        char = text[idx]
        if quote is None:
            if char in ("'", '"'):
                quote = char
            elif char == "\\" and idx + 1 < len(text):
                nxt = text[idx + 1]
                out.append("\x00" if nxt in ("$", "`") else nxt)
                idx += 1
            else:
                out.append(char)
        elif char == quote:
            quote = None
        elif quote == '"' and char == "\\" and idx + 1 < len(text):
            nxt = text[idx + 1]
            if nxt in ("$", "`"):
                out.append("\x00")
            elif nxt in ('"', "\\"):
                out.append(nxt)
            else:
                out.append(char)
                out.append(nxt)
            idx += 1
        else:
            out.append(char)
        idx += 1
    return "".join(out)


def sh_dollar_active(text, idx):
    """True when the `$` at `idx` expands.

    Only a name char, digit, `{`, `(` or one of `@*#?$!-`
    follows an expanding `$`; `$"`, `$'`, a bare `$` and every
    other follower are literal.
    """
    if idx + 1 >= len(text):
        return False
    nxt = text[idx + 1]
    return nxt == "_" or nxt.isalnum() or nxt in "{(@*#?$!-}"


def sh_text_active(text, in_double):
    """True when the shell expands something in `text`.

    Starts unquoted (or inside `"..."` for `in_double`); a `$`
    that expands or a live backtick means the text Python would
    see depends on runtime values. Single-quoted regions are
    literal; backslash escapes are inert.
    """
    quote = '"' if in_double else None
    idx = 0
    while idx < len(text):
        char = text[idx]
        if quote == "'":
            if char == "'":
                quote = None
        elif quote == '"':
            if char == "\\":
                idx += 2
                continue
            if char == "`":
                return True
            if char == "$" and sh_dollar_active(text, idx):
                return True
            if char == '"':
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "\\":
            idx += 2
            continue
        elif char == "`":
            return True
        elif char == "$" and sh_dollar_active(text, idx):
            return True
        idx += 1
    return False


def sh_c_word(line, pos):
    """One shell word from `pos`: `(word, end, closed, active)`.

    Skips leading whitespace; the word ends at unquoted
    whitespace, an unquoted operator, or end of line.
    `closed` is false when a quote is still open there; `active`
    is true when the shell would expand a `$`/backtick in it, so
    a `-c` body word with `active` is runtime-determined text.
    """
    idx = pos
    while idx < len(line) and line[idx] in (" ", "\t"):
        idx += 1
    start = idx
    quote = None
    depth = 0
    in_tick = False
    active = False
    while idx < len(line):
        char = line[idx]
        if quote == "'":
            if char == "'":
                quote = None
        elif quote == '"':
            if char == "\\":
                idx += 2
                continue
            if char == "`" and depth == 0:
                in_tick = not in_tick
            elif not in_tick:
                if char == "$" and line[idx:idx + 2] == "$(":
                    depth += 1
                    idx += 1
                elif char == ")" and depth > 0:
                    depth -= 1
                elif char == '"' and depth == 0:
                    quote = None
            if char == "`":
                active = True
            elif char == "$" and sh_dollar_active(line, idx):
                active = True
        elif char in ("'", '"'):
            quote = char
        elif char == "\\" and idx + 1 < len(line):
            idx += 2
            continue
        elif char in (" ", "\t", ";", "|", "&", "(", ")",
                      ">", "<"):
            break
        else:
            if char == "`":
                active = True
            elif char == "$" and sh_dollar_active(line, idx):
                active = True
        idx += 1
    return (line[start:idx], idx, quote is None, active)


RUNNER_PREFIXES = {"timeout", "setsid", "unshare", "strace", "flock",
                   "nice", "ionice", "taskset", "numactl", "chrt", "stdbuf",
                   "script", "watch", "nohup", "nsenter"}
# Interpreter heads behind `xargs`/`find -exec`: the target script is an
# execution edge even though no wrapper is involved.
SH_SCRIPT_TARGETS = {"sh", "bash", ".", "source", "python3"}
XARGS_VALUE_OPTS = {"-n", "-P", "-s", "-E", "-I", "-a", "-d", "--max-args",
                    "--max-procs", "--max-chars", "--eof", "--replace",
                    "--arg-file", "--delimiter"}


def sh_var_name(word):
    """`$VAR`/`${VAR...}` to `VAR`, else None."""
    if not word.startswith("$"):
        return None
    inner = word[1:].strip("{}")
    return re.split(r"[:\-+=?]", inner, maxsplit=1)[0] or None


# A plausible variable command head after one layer of surrounding
# quotes is stripped: `$T`, `"$T"`, `${A[@]}`, `$@`, `$1`,
# `"$WORK/hammer"`. Splitter debris (`$`, `$(`), locale/ANSI-C
# strings (`$".."`, `$'..'`) and `$`-led syntax fragments (`$0,`
# from an awk program) must stay silent.
SH_DYNAMIC_HEAD_RE = re.compile(r"^\$(?:\{|\w|[@*#?$!-])[^,;|&()<>'\"`]*$")


def sh_head_var(head):
    """Variable name for a variable command head, else None."""
    text = head.strip("\"'")
    if not SH_DYNAMIC_HEAD_RE.match(text):
        return None
    return sh_var_name(text)


def sh_strip_exec(words):
    """Strip one shell `exec`, returning (status, words, clears).

    `exec` replaces the shell with its command, so wrapper/env
    classification must see through it. `("cmd", rest, clears)`
    continues with the command; `("stop", [], clears)` is the
    redirection-only or bare form, which launches nothing;
    `("opaque", words, clears)` is an unknown option, which the
    caller reports as a dynamic row. `clears` is true when `-c`
    asked for an empty environment.
    """
    if not words or words[0] != "exec":
        return ("cmd", list(words), False)
    rest = list(words[1:])
    clears = False
    while rest and rest[0].startswith("-") and rest[0] != "-":
        opt = rest.pop(0)
        if opt == "-c":
            clears = True
        elif opt == "-a":
            if rest:
                rest.pop(0)
        elif opt == "-l":
            pass
        elif opt == "--":
            break
        else:
            return ("opaque", list(words), clears)
    if not rest or re.match(r"^\\d+$", rest[0]):
        return ("stop", [], clears)
    return ("cmd", rest, clears)


def sh_strip_command_builtin(words):
    """Strip `command`/`builtin` layers: (words, query, silent).

    `query` is true for a `command -v/-V` existence check, which
    runs nothing. `silent` is true when the innermost layer
    dispatches as a builtin (`command builtin sudo` can only
    fail); `exec` still passes through because it is itself a
    builtin.
    """
    rest = list(words)
    last_builtin = False
    while rest and rest[0] in ("command", "builtin"):
        layer = rest.pop(0)
        last_builtin = (layer == "builtin")
        while rest and rest[0].startswith("-") and rest[0] != "-":
            flag = rest.pop(0)
            if flag == "--":
                break
            if layer == "command" and flag in ("-v", "-V"):
                return ([], True, True)
    if not rest:
        return ([], False, True)
    if last_builtin and rest[0] != "exec":
        return ([], False, True)
    return (rest, False, False)


def sh_effective_command(words, sudo_vars):
    """(head, rest) with VAR= prefixes and runner chains resolved.

    Skips leading assignments, then one preserving-runner chain
    (`timeout 5 sudo ...`, `xargs -0 sudo ...`, `find ... -exec sudo
    {} ;`), so a wrapper behind a runner still counts. Returns the
    raw head when no wrapper follows a runner.
    """
    idx = 0
    while idx < len(words):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[idx]):
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=\(", words[idx]):
                # Array assignment: skip to the balancing `)`
                # (bash runs a command after one; dash refuses
                # arrays outright, so silence is exact there).
                depth = 0
                while idx < len(words):
                    depth += words[idx].count("(") \
                        - words[idx].count(")")
                    idx += 1
                    if depth <= 0:
                        break
                continue
            idx += 1
            continue
        break
    if idx > 0:
        # Words split on whitespace, so an assignment value with
        # spaces (`tag=$(probe "$a" "$b")`) fragments across
        # words: keep consuming while the skipped prefix is still
        # open inside a span or quote, so span interiors never
        # read as command heads.
        while idx < len(words):
            _, _, unbalanced, _ = sh_split_top(
                " ".join(words[:idx]))
            if not unbalanced:
                break
            idx += 1
    if idx >= len(words):
        return None, []
    head = words[idx]
    rest = words[idx + 1:]
    base = os.path.basename(head)
    if base in RUNNER_PREFIXES:
        for pos, word in enumerate(rest):
            if word.startswith("-"):
                continue
            if os.path.basename(word) in SH_WRAPPERS \
                    or os.path.basename(word) == "env" \
                    or os.path.basename(word) in SH_SCRIPT_TARGETS:
                return word, rest[pos + 1:]
        return head, rest
    if base == "xargs":
        pos = 0
        while pos < len(rest):
            word = rest[pos]
            if word in XARGS_VALUE_OPTS:
                pos += 2
                continue
            if word.startswith("-"):
                pos += 1
                continue
            break
        if pos < len(rest) and (
                os.path.basename(rest[pos]) in SH_WRAPPERS
                or os.path.basename(rest[pos]) == "env"
                or os.path.basename(rest[pos]) in SH_SCRIPT_TARGETS):
            return rest[pos], rest[pos + 1:]
        return head, rest
    if base == "find":
        for pos, word in enumerate(rest):
            if word in ("-exec", "-execdir", "-ok") and pos + 1 < len(rest):
                target = rest[pos + 1]
                if os.path.basename(target) in SH_WRAPPERS \
                        or os.path.basename(target) == "env" \
                        or os.path.basename(target) in SH_SCRIPT_TARGETS:
                    return target, rest[pos + 2:]
        return head, rest
    return head, rest


def sh_python_c_body(rel, origin, func, body, sites, edges):
    """Classify an inline `python3 -c` body as Python, never shell.

    `origin` is the body's first line number; an unparseable body
    refuses loudly rather than falling back to shell scanning
    (at the body's first content line, past leading newlines).
    """
    try:
        visitor = PyScope(rel, body)
    except SyntaxError:
        sites.append((origin + _sh_leading_newlines(body), func,
                      "sh-py-unparseable",
                      body[:80].replace("\n", " "), "-"))
        return
    visitor.visit(visitor.tree)
    for row in visitor.sites:
        sites.append((row["line"] + origin - 1, func,
                      row["construct"], row["program"], row["env"]))
    for _, value in visitor.edges:
        edges.append(value)
    for module, _ in visitor.imports:
        target = resolve_import(rel, module)
        if target is not None and not target.startswith("AMBIGUOUS:"):
            edges.append(target)


def sh_classify_segment(rel, number, func, segment, sudo_vars, sites,
                        edges, _depth=0):
    """Classify one shell command segment into sites/edges."""
    words = sh_strip_keywords(sh_words(segment))
    if not words:
        return
    for word in words:
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word):
            break
        if word.startswith(LLVM + "="):
            # `LLVM_PROFILE_FILE=x cmd`: an override, not a scrub;
            # pinnable, reviewed (expected zero rows).
            sites.append((number, func, "sh-env-llvm",
                          segment.strip()[:100], "-"))
            break
    # Shell-only transparent layers: `exec`, `command`, `builtin`.
    # Each loop pass consumes at least one head word, so this
    # terminates; Python argv never passes through here (`exec` and
    # friends are shell builtins, not binaries).
    clears = False
    while True:
        status, words, layer_clears = sh_strip_exec(words)
        clears = clears or layer_clears
        if status == "stop":
            if clears:
                sites.append((number, func, "sh-exec-c",
                              segment.strip()[:100], "-"))
            return
        if status == "opaque":
            if clears:
                sites.append((number, func, "sh-exec-c",
                              segment.strip()[:100], "-"))
            sites.append((number, func, "sh-dynamic-head",
                          segment.strip()[:100], "-"))
            return
        words, query, silent = sh_strip_command_builtin(words)
        if query or silent:
            return
        if not words or words[0] != "exec":
            break
    if words and words[0] == "eval":
        sh_classify_eval(rel, number, func, words[1:], sudo_vars,
                         sites, edges, _depth)
        return
    head, rest = sh_effective_command(words, sudo_vars)
    if head is None:
        return
    if clears:
        sites.append((number, func, "sh-exec-c",
                      segment.strip()[:100], "-"))
    # A trailing redirection is shell plumbing, not an argument:
    # cut it (with an attached fd) so programs pin without it.
    rest = sh_cut_redirect(rest)
    base = os.path.basename(head)
    var = sh_head_var(head)
    if base == "env" and "-i" in rest:
        program = []
        skip_next = False
        for word in rest:
            if skip_next:
                skip_next = False
                continue
            if word in ("-i", "-"):
                continue
            if word in ("-u", "-S"):
                skip_next = True
                continue
            if word.startswith("-") or re.match(
                    r"^[A-Za-z_][A-Za-z0-9_]*=", word):
                continue
            program.append(word)
        sites.append((number, func, "sh-env-i", " ".join(program)[:100],
                      "-"))
    if base == "env" and "-u" in rest and LLVM in rest:
        sites.append((number, func, "sh-env-u-llvm", " ".join(rest)[:100],
                      "-"))
    elif base == "env" and LLVM in rest:
        # `env LLVM_PROFILE_FILE=x cmd`: an override, not a scrub;
        # pinnable, reviewed (expected zero rows).
        sites.append((number, func, "sh-env-llvm", " ".join(rest)[:100],
                      "-"))
    if base in SH_WRAPPERS:
        sites.append((number, func, "sh-" + base, " ".join(rest)[:100],
                      "-"))
    if var is not None and var in sudo_vars:
        sites.append((number, func, "sh-sudo-var", sudo_vars[var], "-"))
    elif var is not None:
        # An unresolved command head hides the real executable
        # (and any scrub behind it): a typed row, never silent.
        shown = f"{head} {' '.join(rest)}".strip()
        sites.append((number, func, "sh-dynamic-head", shown[:100], "-"))
    if base in ("sh", "bash", "/bin/sh", "/bin/bash", ".", "source",
                "python3", "/usr/bin/python3") \
            or (var is not None and "-I" in rest):
        # A bare `-` script word reads the program from stdin: row
        # it unless a heredoc on the segment supplies the body
        # (heredoc bodies scan separately; a quoted `<<` without a
        # real opener mis-silences, a documented approximation with
        # no in-tree case). `-c` owns its following word, never
        # stdin.
        pos = 0
        while pos < len(rest):
            arg = rest[pos]
            if arg in ("-c", "-lc"):
                pos += 2
                continue
            if arg.strip("\"'") == "-":
                if "<<" not in segment:
                    sites.append((number, func, "sh-dynamic-script",
                                  "-", "-"))
                break
            if arg.startswith("-"):
                pos += 1
                continue
            break
    if base in ("sh", "bash", "/bin/sh", "/bin/bash"):
        # A dynamic script word runs unknown code: row it (`$0`
        # re-executes the file itself, so it stays silent). `sh -s`
        # reads the script from stdin (likewise unknown) whatever
        # follows it; a `-s` past the script word is the script's
        # own argument, never stdin.
        seen_s = False
        for arg in rest:
            if arg.strip("\"'") == "-":
                # Stdin word: the pre-check decided it (rowed unless
                # heredoc-backed); `-s` still needs its own row.
                if seen_s:
                    sites.append((number, func, "sh-dynamic-script",
                                  "-s", "-"))
                break
            if arg in ("-c", "-lc") or arg.startswith("-"):
                seen_s = seen_s or arg == "-s"
                continue
            if seen_s:
                sites.append((number, func, "sh-dynamic-script",
                              "-s", "-"))
            else:
                target = arg.strip("\"'")
                if target.endswith((".sh", ".py")):
                    edges.append(target)
                elif target != "$0" \
                        and sh_head_var(arg) is not None:
                    sites.append((number, func, "sh-dynamic-script",
                                  target[:100], "-"))
            break
        else:
            if seen_s:
                sites.append((number, func, "sh-dynamic-script",
                              "-s", "-"))
        # Constant -c bodies are shell code: scan recursively.
        # Bodies extract from the raw segment (newlines intact),
        # every one of them: stitching consumed their lines, so
        # nothing else scans them.
        for body, _, _ in sh_c_bodies(segment):
            if body:
                sh_classify_text(rel, number, func, body,
                                 sudo_vars, sites, edges,
                                 _depth + 1)
    if base in (".", "source", "python3", "/usr/bin/python3"):
        for arg in rest:
            if arg.strip("\"'") == "-":
                break
            if arg.startswith("-"):
                continue
            target = arg.strip("\"'")
            if target.endswith((".sh", ".py")):
                edges.append(target)
            elif target != "$0" and sh_head_var(arg) is not None:
                sites.append((number, func, "sh-dynamic-script",
                              target[:100], "-"))
            break
    if var is not None and "-I" in rest:
        # A dynamic head with python's `-I` flag runs the first
        # static `.py` argument (`"$T4_TOOL_python3" -I script.py`):
        # edge it like a static python3 call. A non-python head
        # with `-I` (grep, ls) would over-edge instead of hiding;
        # the tree has none (every in-tree instance is a pinned
        # python), and a new one fails loudly at re-pin review.
        for arg in rest:
            if arg.strip("\"'") == "-":
                break
            if arg.startswith("-"):
                continue
            target = arg.strip("\"'")
            if target.endswith(".py"):
                edges.append(target)
            elif target != "$0" and sh_head_var(arg) is not None:
                sites.append((number, func, "sh-dynamic-script",
                              target[:100], "-"))
            break
    if base == "python3":
        # Backstop for `python3 -c` bodies the line mask missed
        # (it handles the common shapes first, newlines intact):
        # a body of exactly `pass` is its marker (or an inert
        # literal body), skipped, never parsed twice.
        for body, active, _ in sh_c_bodies(segment):
            if not body or body == "pass":
                continue
            if active:
                sites.append((number, func, "sh-py-dynamic",
                              body[:100], "-"))
            else:
                sh_python_c_body(rel, number, func, body,
                                 sites, edges)
    if base in SH_WRAPPERS or base == "env" or var is not None:
        # A `-c` body behind a wrapper, `env` or a dynamic head
        # (`sudo sh -c '...'`, `su -c '...'`, `"$X" sh -c '...'`)
        # still runs: parse it as shell, or as Python behind
        # `python3 -c`. `su` owns its `-c`; otherwise the word
        # before `-c` must be an interpreter, so `./tool -c file`
        # stays silent. Any other literal head (`echo sh -c ...`)
        # prints rather than runs, so it stays silent too. A
        # dynamic word before `-c` (`"$SH" -c '...'`) may be an
        # interpreter: a constant body parses as shell (a data
        # body over-reports, never hides), while a body the outer
        # shell expands rows `sh-c-dynamic` for review.
        for body, active, prev in sh_c_bodies(segment):
            if not body:
                continue
            prev_base = os.path.basename(prev)
            if base == "su" or prev_base in (
                    "sh", "bash", "/bin/sh", "/bin/bash"):
                sh_classify_text(rel, number, func, body,
                                 sudo_vars, sites, edges,
                                 _depth + 1)
            elif prev_base == "python3":
                if body == "pass":
                    continue
                if active:
                    sites.append((number, func, "sh-py-dynamic",
                                  body[:100], "-"))
                else:
                    sh_python_c_body(rel, number, func, body,
                                     sites, edges)
            elif sh_head_var(prev) is not None:
                if active:
                    sites.append((number, func, "sh-c-dynamic",
                                  body[:100], "-"))
                else:
                    sh_classify_text(rel, number, func, body,
                                     sudo_vars, sites, edges,
                                     _depth + 1)


def sh_c_bodies(segment):
    """[(body, active, prev)] for each top-level `-c` body.

    Bodies extract from the raw segment (newlines intact); a
    `-c` nested inside an earlier body never starts a new one
    (the scan continues past the body's end). `prev` is the
    word before `-c` (gating). Several bodies per segment are
    all code when routed to interpreters (`sudo sh -c '...'
    ... setpriv ... sh -c '...'`); when one is data instead,
    parsing it over-reports (never hides).
    """
    found = []
    cursor = 0
    while True:
        dash = re.search(r"(^|\s)-(c|lc)\s", segment[cursor:])
        if dash is None:
            break
        abs_start = cursor + dash.start()
        abs_end = cursor + dash.end()
        before = segment[:abs_start].split()
        prev = before[-1] if before else ""
        word, end, closed, _ = sh_c_word(segment, abs_end)
        if not word:
            cursor = abs_end
            continue
        body, active = sh_c_body_text(segment[abs_end:])
        found.append((body, active, prev))
        if not closed:
            break
        cursor = end
    return found


def sh_seg_py_c(segment):
    """End offset of the first `-c` word in a `python3 -c` segment.

    The effective head must be `python3` (runner-transparent) or a
    wrapper/`env`/dynamic head with a `python3` word before `-c`;
    anything else runs no Python body. None when absent.
    """
    words = sh_strip_keywords(sh_words(segment))
    head, rest = sh_effective_command(words, {})
    if head is None:
        return None
    base = os.path.basename(head)
    gated = base == "python3"
    if not gated and (base in SH_WRAPPERS or base == "env"
                      or sh_head_var(head) is not None):
        for pos, arg in enumerate(rest):
            if arg in ("-c", "-lc"):
                prev = rest[pos - 1] if pos > 0 else ""
                gated = os.path.basename(prev) == "python3"
                break
    if not gated:
        return None
    cursor = 0
    for word in words:
        at = segment.find(word, cursor)
        if at < 0:
            continue
        if word in ("-c", "-lc"):
            return at + len(word)
        cursor = at + len(word)
    return None


def sh_c_body_text(tail):
    """`(body, active)` for a `-c` tail.

    A quoted tail is one shell word (quote-removed); an unquoted
    tail keeps every word, matching plain splitting. `active`
    means the shell expands a `$`/backtick in it, so the body
    Python sees is runtime-determined.
    """
    if tail.lstrip(" \t")[:1] in ("'", '"'):
        word, _, _, active = sh_c_word(tail, 0)
        return (sh_unquote(word), active)
    return (sh_unquote(tail), sh_text_active(tail, False))


def _sh_leading_newlines(body):
    """Newlines before the body's first content line (often 0)."""
    return len(body) - len(body.lstrip("\n"))


def sh_mask_py_c_line(line):
    """`(masked, bodies)`: mask single-line `python3 -c` body words.

    Each masked span becomes `'pass'` so body-internal separators
    never split the line; the bodies return `(quote-removed text,
    active, word offset)` for Python parsing. An unclosed body
    word is multi-line (handled by collection), never masked.
    """
    segments = sh_command_words(line)
    spans = []
    bodies = []
    cursor = 0
    for seg in segments:
        start = line.index(seg, cursor)
        cursor = start + len(seg)
        dash_end = sh_seg_py_c(seg)
        if dash_end is None:
            continue
        # The body word can span segments (it holds separators);
        # scan it on the line from the segment-relative -c end.
        word, end, closed, active = sh_c_word(line, start + dash_end)
        if not word or not closed:
            continue
        word_start = line.index(word, start + dash_end)
        spans.append((word_start, end))
        bodies.append((sh_unquote(word), active, word_start))
    masked = line
    for span_start, span_end in reversed(spans):
        masked = masked[:span_start] + "'pass'" + masked[span_end:]
    return (masked, bodies)


def sh_py_c_opener(stripped):
    """`(quote, tail)` if the line opens a multi-line `python3 -c` body.

    The first body word after `-c` must be unclosed on the line; a
    closed first word is single-line (masked and parsed inline),
    even when later words dangle.
    """
    cursor = 0
    for segment in sh_command_words(stripped):
        start = stripped.index(segment, cursor)
        cursor = start + len(segment)
        dash_end = sh_seg_py_c(segment)
        if dash_end is None:
            continue
        # Like the mask, scan on the line: the word can span
        # segments, and only an unclosed-at-EOL word opens.
        word, _, closed, _ = sh_c_word(stripped, start + dash_end)
        if not word or closed:
            continue
        for pos, char in enumerate(word):
            if char in ("'", '"') and not (
                    char == '"' and pos > 0
                    and word[pos - 1] == "\\"):
                return (char, word[:pos] + word[pos + 1:])
    return None


def sh_py_c_closer(line, quote, depth=0, in_tick=False):
    """`(index, depth, in_tick)` for the closing quote, else `(None, ...)`.

    Shell-exact: inside `'...'` every quote closes (nothing
    escapes); inside `"..."` backslash escapes and `$(...)`,
    `${...}` and backtick sub-contexts do not count. The
    sub-context state carries across body lines.
    """
    if quote == "'":
        idx = line.find("'")
        return (idx if idx >= 0 else None, 0, False)
    idx = 0
    while idx < len(line):
        char = line[idx]
        if char == "\\":
            idx += 2
            continue
        if char == "`" and depth == 0:
            in_tick = not in_tick
        elif not in_tick:
            if line[idx:idx + 2] in ("$(", "${"):
                depth += 1
                idx += 1
            elif char in (")", "}") and depth > 0:
                depth -= 1
            elif char == '"' and depth == 0:
                return (idx, depth, in_tick)
        idx += 1
    return (None, depth, in_tick)


def sh_collect_py_c_bodies(joined_all, skip):
    """`[(opener, quote, body, origin)]` multi-line `python3 -c` bodies.

    Lines already claimed by heredocs (`skip`) never open a body,
    and an unclosed body runs to end of file (the fragment then
    refuses loudly as unparseable).
    """
    found = []
    claimed = set(skip)
    numbered = list(joined_all)
    for pos, (number, raw) in enumerate(numbered):
        if number in claimed:
            continue
        opened = sh_py_c_opener(strip_sh_comment(raw))
        if opened is None:
            continue
        quote, tail = opened
        parts = [tail] if tail else []
        origin = number if tail else number + 1
        cursor = pos + 1
        depth = 0
        in_tick = False
        while cursor < len(numbered):
            _, line_raw = numbered[cursor]
            at, depth, in_tick = sh_py_c_closer(line_raw, quote,
                                               depth, in_tick)
            if at is not None:
                parts.append(line_raw[:at])
                for claim_no, _ in numbered[pos + 1:cursor]:
                    claimed.add(claim_no)
                break
            parts.append(line_raw)
            cursor += 1
        else:
            for claim_no, rest_raw in numbered[pos + 1:]:
                parts.append(rest_raw)
                claimed.add(claim_no)
        body = "\n".join(parts)
        found.append((number, quote, body, origin))
    return found, claimed


def sh_sudo_assign(stripped, sudo_vars):
    """Record `VAR=...sudo...` argv holders (keyop $SUDO shape)."""
    assign = SH_ASSIGN_RE.match(stripped)
    if assign and "sudo" in assign.group(2):
        sudo_vars[assign.group(1)] = assign.group(2).strip()[:80]


def sh_llvm_stripped_checks(stripped, number, func, sites):
    """LLVM-targeting removals fail flat (checked by the caller)."""
    if re.search(r"(^|[;&|])\s*unset\s+[^\n;|&]*" + LLVM, stripped):
        sites.append((number, func, "sh-unset-llvm", stripped.strip()[:80],
                      "-"))
    if re.search(r"export\s+-n\b[^\n]*" + LLVM, stripped) \
            or re.search(r"(declare|typeset)\s+\+x\b[^\n]*" + LLVM,
                         stripped):
        sites.append((number, func, "sh-unexport-llvm",
                      stripped.strip()[:80], "-"))


def sh_sites_and_edges(rel, text):
    """Sites, edges and sudo-holding vars for one shell source."""
    sites = []
    edges = []
    sudo_vars = {}
    func = "<top>"
    raw_lines = text.splitlines()
    joined_all = join_continuations(raw_lines)
    bodies = sh_heredoc_bodies(joined_all)
    body_lines = set()
    for start, end, _, _, _ in bodies:
        body_lines.update(range(start + 1, end + 1))
    # Lines open inside a quote or span join their continuations
    # (a multi-line `$(...)` classifies whole); heredoc bodies
    # stay out (scanned per consumer below).
    stitched = sh_stitch_lines(joined_all, body_lines)
    stitched_pairs = [(number, bare) for number, bare, _ in
                      stitched]
    py_c_bodies, claimed = sh_collect_py_c_bodies(stitched_pairs,
                                                  body_lines)
    for number, bare, original in stitched:
        if number in claimed:
            # A collected multi-line `python3 -c` body, not
            # shell: parsed as Python below.
            continue
        for pline in bare.split("\n"):
            header = SH_FUNC_RE.match(pline)
            if header:
                func = header.group(1)
            sh_sudo_assign(pline, sudo_vars)
        file_edges = []
        sh_classify_text(rel, number, func,
                         strip_sh_comment_joint(original),
                         sudo_vars, sites, file_edges)
        edges.extend((rel, target) for target in file_edges)
    # Heredoc bodies by consumer (function scope at the redirect line).
    for start, end, consumer, body, quoted in bodies:
        body_func = "<top>"
        for number, raw in joined_all:
            if number >= start:
                break
            header = SH_FUNC_RE.match(strip_sh_comment(raw))
            if header:
                body_func = header.group(1)
        if consumer == "data":
            if not quoted:
                # An unquoted body expands: `$(...)` and backtick
                # spans in it execute (quotes and parens outside
                # them are literal data). Scan spans only; the
                # body itself is data, not shell statements.
                spans, spanning = sh_heredoc_substitutions(body)
                if spanning:
                    sites.append((start + 1, body_func,
                                  "sh-unbalanced",
                                  body[:100].replace("\n", " "),
                                  "-"))
                for offset, inner in spans:
                    file_edges = []
                    sh_classify_text(
                        rel, start + 1 + body.count("\n", 0, offset),
                        body_func, inner, sudo_vars, sites,
                        file_edges)
                    edges.extend((rel, target)
                                 for target in file_edges)
            continue
        if consumer == "python":
            try:
                visitor = PyScope(rel, body)
            except SyntaxError:
                sites.append((start + 1, body_func, "sh-py-unparseable",
                              body[:80].replace("\n", " "), "-"))
                continue
            visitor.visit(visitor.tree)
            for row in visitor.sites:
                sites.append((row["line"] + start, body_func,
                              row["construct"], row["program"], row["env"]))
            for _, value in visitor.edges:
                edges.append((rel, value))
            for module, _ in visitor.imports:
                target = resolve_import(rel, module)
                if target is not None and not target.startswith(
                        "AMBIGUOUS:"):
                    edges.append((rel, target))
        elif consumer == "shell":
            numbered = list(enumerate(body.split("\n"),
                                      start=start + 1))
            for entry, _, original in sh_stitch_lines(numbered,
                                                      set()):
                file_edges = []
                sh_classify_text(rel, entry, body_func,
                                 strip_sh_comment_joint(original),
                                 sudo_vars, sites, file_edges)
                edges.extend((rel, target) for target in file_edges)
    # Collected multi-line `python3 -c` bodies, parsed as Python.
    # A `"`-body with a live `$`/backtick is runtime-determined
    # text (the shell expands before Python sees it): a reviewable
    # dynamic row, never a parse.
    for opener, quote, body, origin in py_c_bodies:
        body_func = "<top>"
        for number, raw in joined_all:
            if number >= opener:
                break
            header = SH_FUNC_RE.match(strip_sh_comment(raw))
            if header:
                body_func = header.group(1)
        if quote == '"' and sh_text_active(body, True):
            sites.append((origin, body_func, "sh-py-dynamic",
                          body[:100].replace("\n", " "), "-"))
            continue
        file_edges = []
        sh_python_c_body(rel, origin, body_func, body, sites,
                         file_edges)
        edges.extend((rel, target) for target in file_edges)
    # Deduplicate (a `-c` body can report through both the inline
    # recursion and the split top-level segments).
    seen = set()
    unique = []
    for site in sites:
        if site not in seen:
            seen.add(site)
            unique.append(site)
    seen_edges = set()
    unique_edges = []
    for edge in edges:
        if edge not in seen_edges:
            seen_edges.add(edge)
            unique_edges.append(edge)
    return unique, unique_edges


def rs_blank(text):
    """Blank Rust comments/strings/chars to spaces (offsets kept).

    Returns (blanked chars list, string literals [(value, start, end)]).
    Mirrors the coverage_env_closure lexer: line/block comments
    (nested), strings, chars, raw strings.
    """
    chars = list(text)
    out = list(text)
    literals = []
    state = "code"
    depth = 0
    hashes = 0
    blank_from = None
    index = 0

    def blank_through(begin, end):
        for slot in range(begin, min(end, len(out))):
            if out[slot] != "\n":
                out[slot] = " "

    while index < len(chars):
        here = chars[index]
        nxt = chars[index + 1] if index + 1 < len(chars) else "\0"
        if state == "code":
            if here == "/" and nxt == "/":
                blank_from = index
                state = "line"
                index += 2
            elif here == "/" and nxt == "*":
                blank_from = index
                state = "block"
                depth = 1
                index += 2
            elif here == '"':
                blank_from = index
                state = "str"
                index += 1
            elif here == "r" and nxt in ('"', "#"):
                count = 0
                while index + 1 + count < len(chars) \
                        and chars[index + 1 + count] == "#":
                    count += 1
                if index + 1 + count < len(chars) \
                        and chars[index + 1 + count] == '"':
                    blank_from = index
                    state = "raw"
                    hashes = count
                    index += 2 + count
                else:
                    index += 1
            elif here == "'":
                nxt2 = chars[index + 2] if index + 2 < len(chars) else "\0"
                if nxt == "\\" or nxt2 == "'":
                    blank_from = index
                    state = "char"
                    index += 1
                else:
                    index += 1
            else:
                index += 1
        elif state == "line":
            if here == "\n":
                blank_through(blank_from, index)
                blank_from = None
                state = "code"
            index += 1
        elif state == "block":
            if here == "/" and nxt == "*":
                depth += 1
                index += 2
            elif here == "*" and nxt == "/":
                depth -= 1
                index += 2
                if depth == 0:
                    blank_through(blank_from, index)
                    blank_from = None
                    state = "code"
            else:
                index += 1
        elif state == "str":
            if here == "\\":
                index += 2
            elif here == '"':
                literals.append(("".join(chars[blank_from + 1:index]),
                                 blank_from, index + 1))
                blank_through(blank_from, index + 1)
                blank_from = None
                state = "code"
                index += 1
            else:
                index += 1
        elif state == "char":
            if here == "\\":
                index += 2
            elif here == "'":
                blank_through(blank_from, index + 1)
                blank_from = None
                state = "code"
                index += 1
            else:
                index += 1
        elif state == "raw":
            closer = '"' + "#" * hashes
            if "".join(chars[index:index + len(closer)]) == closer:
                literals.append(("".join(
                    chars[blank_from + 2 + hashes:index]),
                    blank_from, index + len(closer)))
                blank_through(blank_from, index + len(closer))
                blank_from = None
                state = "code"
                index += len(closer)
            else:
                index += 1
    if blank_from is not None:
        blank_through(blank_from, len(out))
    return out, literals


def rs_unescape(text, span_start, value):
    """A cooked-string literal to its runtime text (raw strings kept).

    Only the escapes a `-c` body plausibly holds: single-char maps,
    backslash-newline continuations and \\x/\\u{...}. Anything else
    stays literal (fail-loud: unparseable bodies become rows).
    """
    if span_start < len(text) and text[span_start] == "r":
        return value
    simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\",
              '"': '"', "'": "'"}
    out = []
    index = 0
    while index < len(value):
        here = value[index]
        if here != "\\" or index + 1 >= len(value):
            out.append(here)
            index += 1
            continue
        nxt = value[index + 1]
        if nxt in simple:
            out.append(simple[nxt])
            index += 2
        elif nxt == "\n":
            # Line continuation: Rust strips the newline and the
            # next line's leading whitespace.
            index += 2
            while index < len(value) and value[index] in " \t":
                index += 1
        elif nxt == "x" and re.fullmatch(
                r"[0-9a-fA-F]{2}", value[index + 2:index + 4]):
            out.append(chr(int(value[index + 2:index + 4], 16)))
            index += 4
        elif nxt == "u" and value[index + 2:index + 3] == "{":
            close = value.find("}", index + 3)
            digits = value[index + 3:close] if close != -1 else ""
            if close != -1 and re.fullmatch(r"[0-9a-fA-F]{1,6}", digits):
                out.append(chr(int(digits, 16)))
                index = close + 1
            else:
                out.append(here)
                index += 1
        else:
            out.append(here)
            index += 1
    return "".join(out)


def rs_execution_windows(blanked):
    """(start, end) offsets of Rust execution-call windows.

    From `run_ok(`/`run_native_python_suite(`/`run_group(`/`Command::new(`
    to the first `;` at depth zero (covers `.arg` chains) or the
    `}` closing an outer block (a tail-expression call must not bleed
    into the next function); `let NAME = Command...` extends through
    following `NAME.` statements.
    """
    text = "".join(blanked)
    windows = []
    for match in re.finditer(
            r"(?:run_ok|run_native_python_suite|run_group|Command::new)\s*\(",
            text):
        start = match.start()
        depth = 0
        index = match.end() - 1
        end = len(text)
        while index < len(text):
            char = text[index]
            if char in "([":
                depth += 1
            elif char in ")]":
                depth -= 1
            elif char == "{":
                depth += 1
            elif char == "}":
                if depth == 0:
                    end = index
                    break
                depth -= 1
            elif char == ";" and depth == 0:
                end = index + 1
                break
            index += 1
            if index - start > 6000:
                end = index
                break
        # `let NAME = Command...;` chains continue by statement.
        prefix = text[max(0, start - 120):start]
        bind = re.search(
            r"let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*$",
            prefix)
        if bind and "Command" in text[start:end]:
            name = bind.group(1)
            tail = text[end:]
            advance = 0
            for line in tail.splitlines(keepends=True):
                if re.match(r"\s*" + re.escape(name) + r"\s*\.", line):
                    advance += len(line)
                    if re.search(r"\.(output|status|spawn)\s*\(", line):
                        break
                elif line.strip() == "" or line.strip().startswith("//"):
                    advance += len(line)
                else:
                    break
                if advance > 3000:
                    break
            end += advance
        windows.append((start, end))
    return windows


SCRIPT_LITERAL_RE = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:py|sh))\b")
CLASS_REF_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*Tests)\.test_[A-Za-z_0-9]+")

CLASS_INDEX = None


def class_index():
    """Test-class name -> sorted defining .py files (built once)."""
    global CLASS_INDEX
    if CLASS_INDEX is None:
        index = {}
        for rel, full in iter_sources():
            if not rel.endswith(".py"):
                continue
            try:
                text = full.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            for match in re.finditer(
                    r"^class ([A-Za-z_][A-Za-z0-9_]*Tests)\b", text, re.M):
                index.setdefault(match.group(1), []).append(rel)
        CLASS_INDEX = {key: sorted(value)
                       for key, value in index.items()}
    return CLASS_INDEX


def rs_fn_chunks(blanked):
    """Split offsets into `fn`-body chunks (top-level code is chunk -1).

    Bindings only apply inside their chunk: every test `fn` re-binds
    `test`/`script`, so a file-global NAME table would cross-wire
    suites. Top-level `const` items (chunk -1) stay global.
    """
    text = "".join(blanked)
    bounds = [match.start() for match in re.finditer(
        r"^\s*fn\s+[A-Za-z_][A-Za-z0-9_]*", text, re.MULTILINE)]

    def chunk_at(offset):
        chunk = -1
        for idx, bound in enumerate(bounds):
            if bound <= offset:
                chunk = idx
            else:
                break
        return chunk

    return chunk_at


def scan_cooked_body(original, assign_end):
    """A cooked literal RHS past the window cap, or None.

    `assign_end` sits after `= `: skip whitespace, expect the opening
    quote, then scan with escape awareness for the closing quote.
    """
    head = re.match(r'\s*"', original[assign_end:assign_end + 40])
    if not head:
        return None
    index = assign_end + head.end()
    while index < len(original):
        here = original[index]
        if here == "\\":
            index += 2
            continue
        if here == '"':
            return original[assign_end + head.end():index]
        if here == "\n":
            # Cooked literals never span lines raw (a continuation
            # backslash would have skipped the newline above).
            return None
        index += 1
    return None


def rs_indirection_bindings(original, blanked, chunk_at):
    """(chunk, NAME) -> joined path for path-shaped bindings.

    Shapes: `.join("a").join("b.py")` (literals /-joined),
    `concat!("a", "b.py")` (literals concatenated), `Path::new("p")`,
    `format!("{}/p", ...)` (each literal resolved separately) and a
    bare literal RHS. Anything else (call results, computed paths)
    yields no binding: a use without a binding is unresolved.
    """
    text = "".join(blanked)
    bindings = []
    code = []
    # Names bound to fresh tempdirs: joins under them are generated.
    temp_names = set()
    for temp_match in re.finditer(
            r"(?:let|const)\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)"
            r"\s*(?::\s*[^=;]+)?=\s*[^;]{0,200}?"
            r"(TempDir|tempdir|tempfile|mktemp|create_temp|test_scratch)",
            text):
        temp_names.add(temp_match.group(1))
    for match in re.finditer(
            # No trailing `\s*`: a blanked literal RHS is all spaces,
            # so greedy whitespace would run past it to the `;` and
            # leave an empty statement slice (bare-literal bindings
            # would never match). Branches skip space themselves.
            r"(?:let|const)\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)"
            r"\s*(?::\s*[^=;]+)?=",
            text):
        name = match.group(1)
        stop = text.find(";", match.end(), match.end() + 800)
        stop = match.end() + 800 if stop < 0 else stop
        stmt_blank = text[match.end():stop]
        stmt = original[match.end():stop]
        lits = re.findall(r'"((?:[^"\\]|\\.)*)"', stmt)
        path = None
        base = stmt_blank.split(".join(")[0].split("=")[-1] \
            if ".join(" in stmt_blank else ""
        temp = bool(re.search(
            r"(scratch|tmp|temp|TempDir|tempdir|mktemp|temp_dir)\b", base))
        temp = temp or any(
            re.search(r"\b" + re.escape(temp_name) + r"\b", base)
            for temp_name in temp_names)
        if ".join(" in stmt_blank:
            # Only literals directly inside join() parens: the rest of
            # the statement (sibling args) is not part of the path.
            joined = re.findall(r"\.join\(\s*\"((?:[^\"\\]|\\.)*)\"",
                                stmt)
            if joined:
                path = "/".join(joined)
        elif "concat!(" in stmt_blank:
            if lits:
                path = "".join(lits)
        elif "Path::new(" in stmt_blank or "format!(" in stmt_blank:
            for lit in lits:
                if SCRIPT_LITERAL_RE.search(lit):
                    path = lit
                    break
        elif re.match(r'\s*"', stmt):
            path = lits[0] if lits else None
            if lits:
                code.append((match.start(), chunk_at(match.start()),
                             name, lits[0]))
            else:
                # A cooked body past the 800-char window: scan the
                # full original with escape awareness.
                literal = scan_cooked_body(original, match.end())
                if literal is not None:
                    code.append((match.start(), chunk_at(match.start()),
                                 name, literal))
        else:
            raw = re.match(r'\s*r(#*)"', stmt)
            if raw:
                # A raw body (`let driver = r#"..."`): the closer
                # search runs on the full original (drivers are long).
                closer = '"' + raw.group(1)
                start = match.end() + raw.end()
                end = original.find(closer, start)
                if end != -1:
                    code.append((match.start(), chunk_at(match.start()),
                                 name, original[start:end]))
        if path is not None and SCRIPT_LITERAL_RE.search(path):
            chunk = chunk_at(match.start())
            bindings.append(
                (match.start(), chunk, name, path, temp))
    return bindings, code


RS_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+|async\s+|unsafe\s+|"
    r"extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
RS_IMPL_RE = re.compile(
    r"\bimpl\b(?:\s*<[^;{}]*)?\s+(?:[A-Za-z_][A-Za-z0-9_]*\s+)?"
    r"(?:\bfor\b\s+)?([A-Za-z_][A-Za-z0-9_]*)")


def rs_scope_at(blanked_lines, number):
    """Nearest `fn` scope (plus `impl` type) above a line.

    Takes BLANKED lines (strings/comments carry no braces) and walks
    the whole file with brace balance: the nearest `fn` above the
    site whose body is still open there, then the nearest still-open
    `impl` above that. Deep sites in long functions resolve (a
    60-line textual scan returned `<top>` for them).
    """
    prior = blanked_lines[:number - 1]
    balance = 0
    func = None
    for back in range(len(prior) - 1, -1, -1):
        line = prior[back]
        balance += line.count("{") - line.count("}")
        if func is None:
            hit = RS_FN_RE.match(line)
            if hit and balance > 0:
                func = hit.group(1)
                balance = 0
        else:
            hit = RS_IMPL_RE.search(line)
            if hit and balance > 0:
                return hit.group(1) + "::" + func
    return func if func is not None else "<top>"


BASENAME_INDEX = None


def basename_index():
    """Basename -> sorted repo paths for .py/.sh (built once)."""
    global BASENAME_INDEX
    if BASENAME_INDEX is None:
        index = {}
        for rel, _ in iter_sources():
            if rel.endswith((".py", ".sh")):
                index.setdefault(os.path.basename(rel), []).append(rel)
        BASENAME_INDEX = {key: sorted(value)
                          for key, value in index.items()}
    return BASENAME_INDEX


def rs_c_bodies(rel, text, blanked, literals, windows, chunk_at,
                code_binds):
    """`python3 -c` bodies: inline sites, import edges, consumed spans.

    The body is the literal after `-c` (`, "-c", "body"` /
    `.arg("-c").arg("body")` / `format!` variants), or a NAME resolved
    through bindings (`let driver = r#"..."`). Bodies are unescaped
    to runtime text; `format!` placeholders become `0`. A body that
    parses contributes its sites and import edges; one that fails
    parses silently only when it has neither python markers nor
    spawn indicators. Returned consumed indices are code, not paths:
    the generic literal scan must skip them.
    """
    blines = "".join(blanked).splitlines()
    flat_text = "".join(blanked)
    sites = []
    edges = []
    consumed = set()
    index_of = {(span_start, span_end): idx
                for idx, (_, span_start, span_end) in enumerate(literals)}
    for start, end in windows:
        in_window = [(idx, value, span_start, span_end)
                     for idx, (value, span_start, span_end)
                     in enumerate(literals)
                     if span_start >= start and span_end <= end]
        programs = {value for _, value, _, _ in in_window}
        if "python3" not in programs \
                and "/usr/bin/python3" not in programs:
            continue
        for pos, (_, value, span_start, span_end) in enumerate(in_window):
            if value != "-c":
                continue
            body = None
            body_start = span_end
            body_span = None
            formatted = False
            gap = flat_text[span_end:end]
            var = re.match(
                r"\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)\]]", gap)
            argvar = re.match(
                r"\)\s*\.\s*args?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)",
                gap)
            match = var or argvar
            # The NAME must end before the next literal starts (or the
            # window ends when `-c NAME` is terminal).
            next_start = in_window[pos + 1][2] \
                if pos + 1 < len(in_window) else end
            if match and span_end + len(match.group(0)) < next_start:
                # `-c NAME, ...` / `.arg("-c").arg(NAME)`: resolve the
                # variable body.
                wanted = match.group(1)
                chunk = chunk_at(start)
                for pos2, bchunk, bname, literal in code_binds:
                    if bname == wanted and pos2 < start and (
                            bchunk == -1 or bchunk == chunk):
                        body = literal
                        break
            if body is None and pos + 1 < len(in_window):
                cand = in_window[pos + 1]
                between = flat_text[span_end:cand[2]]
                if re.fullmatch(r"\s*,\s*", between):
                    body, body_start = cand[1], cand[2]
                    body_span = (cand[2], cand[3])
                elif re.fullmatch(
                        r"\)\s*\.\s*args?\s*\(\s*(?:format!\s*\(\s*)?",
                        between):
                    body, body_start = cand[1], cand[2]
                    body_span = (cand[2], cand[3])
                    formatted = "format!" in between
            if body is None:
                continue
            if body_span is not None and body_span in index_of:
                consumed.add(index_of[body_span])
            if formatted:
                runtime = rs_unescape(text, body_start, body)
                runtime = runtime.replace("{{", "{").replace("}}", "}")
                runtime = re.sub(r"\{[^{}]*\}", "0", runtime)
                candidates = [runtime]
            else:
                # Raw first (a raw body parses as is); cooked bodies
                # with escapes parse after unescaping.
                candidates = [body, rs_unescape(text, body_start, body)]
            visitor = None
            for candidate in candidates:
                try:
                    visitor = PyScope(rel, candidate)
                except SyntaxError:
                    continue
                break
            line = text.count("\n", 0, body_start) + 1
            scope = rs_scope_at(blines, line) + ":py-c"
            if visitor is None:
                probe = candidates[-1]
                if re.search(r"\b(import|def|print|sys\.|os\.)\b", probe) \
                        or CODE_SPAWN_RE.search(probe):
                    sites.append({
                        "file": rel, "scope": scope, "line": line,
                        "col": 0, "construct": "rs-py-unparseable",
                        "program": norm_expr(probe, 100), "env": "-"})
                continue
            visitor.visit(visitor.tree)
            for row in visitor.sites:
                row = dict(row)
                row["scope"] = scope
                row["line"] = line
                sites.append(row)
            for module, _ in visitor.imports:
                target = resolve_import(rel, module)
                if target is not None and not target.startswith(
                        "AMBIGUOUS:"):
                    edges.append((rel, target))
    return sites, edges, consumed


def rs_facts(rel, full):
    """Execution edges, shebang sites, scrubbed roots for one Rust file."""
    try:
        text = full.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return [], [], [], []
    blanked, literals = rs_blank(text)
    windows = rs_execution_windows(blanked)
    chunk_at = rs_fn_chunks(blanked)
    bindings, code_binds = rs_indirection_bindings(text, blanked,
                                                   chunk_at)
    edges = []
    unresolved = []
    scrubbed = []
    caller_dir = str(Path(rel).parent)

    def resolve(value):
        """A script literal to a repo path, ambiguous marker, or None.

        Whole values and /-paths first (crate-ancestor walk for
        relative joins), then unique basenames. Bare-basename
        substrings of longer prose are not paths (a `sh -c` body is
        scanned as shell instead).
        """
        whole = value.strip()
        cands = []
        if SCRIPT_LITERAL_RE.fullmatch(whole):
            cands.append(whole)
        cands.extend(match for match in SCRIPT_LITERAL_RE.findall(value)
                     if "/" in match)
        for cand in cands:
            cand = cand.lstrip("/")
            if (ROOT / cand).is_file():
                return cand
            here = Path(caller_dir)
            while True:
                if (ROOT / here / cand).is_file():
                    return str(here / cand)
                if str(here) in (".", ""):
                    break
                here = here.parent
        base = whole.strip("\"'")
        if "/" not in base and base.endswith((".py", ".sh")) \
                and SCRIPT_LITERAL_RE.fullmatch(base):
            found = basename_index().get(base, [])
            if len(found) == 1:
                return found[0]
            if len(found) > 1:
                return "AMBIGUOUS:" + base + " (use a join path)"
        return None

    in_window = [False] * len(literals)
    for start, end in windows:
        for idx, (_, span_start, span_end) in enumerate(literals):
            if span_start >= start and span_end <= end:
                in_window[idx] = True
    # Inline `-c` bodies first: consumed spans are code, not paths,
    # so the generic literal scan below skips them.
    c_sites, c_edges, consumed = rs_c_bodies(
        rel, text, blanked, literals, windows, chunk_at, code_binds)
    edges.extend(c_edges)
    # Indirection: a NAME used inside a window resolves to its
    # nearest preceding binding in the same chunk (top-level chunk -1
    # is global). Temp-dir joins are generated stubs: no static edge,
    # and the rs-shebang rows pin their written content.
    flat = "".join(blanked)

    def binding_for(name, start):
        chunk = chunk_at(start)
        best = None
        for pos, bchunk, bname, path, temp in bindings:
            if bname != name or pos >= start:
                continue
            if bchunk != -1 and bchunk != chunk:
                continue
            if best is None or pos > best[0]:
                best = (pos, path, temp)
        if best is None:
            return None, False
        if best[2]:
            return None, True
        return best[1], False

    for start, end in windows:
        for name in set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*",
                                   flat[start:end])):
            path, temp = binding_for(name, start)
            if path is None or temp:
                continue
            target = resolve(path)
            if target is None:
                unresolved.append((rel, 0, f"{name}={path}"))
            elif target.startswith("AMBIGUOUS:"):
                unresolved.append((rel, 0, target))
            else:
                edges.append((rel, target))
    for idx, (value, span_start, span_end) in enumerate(literals):
        if not in_window[idx]:
            continue
        if idx in consumed:
            continue
        line = text.count("\n", 0, span_start) + 1
        # Suite linkage by class name (`XxxTests.test_yyy` argv past a
        # dynamic script path): an edge to every file defining the
        # class (superset; collisions over-reach, never under-).
        for cls in set(CLASS_REF_RE.findall(value)):
            found = class_index().get(cls, [])
            if not found:
                unresolved.append((rel, line, f"class:{cls}"))
            for target in found:
                edges.append((rel, target))
        # A `-c` body is shell code: scan for edges, not prose
        # (substitution spans too: `sh x.sh` inside `$(...)`
        # still executes the script).
        if re.search(r"(^|\s)-(c|lc)\s", " " + value) or value.lstrip(
                ).startswith(("sh -c", "bash -c")):
            pending = [value]
            seen_values = set()
            while pending:
                scan_value = pending.pop()
                if scan_value in seen_values:
                    continue
                seen_values.add(scan_value)
                for sub in sh_command_words(scan_value):
                    words = sh_words(sub)
                    head, rest = sh_effective_command(words, {})
                    if head is None:
                        continue
                    if os.path.basename(head) in (
                            "sh", "bash", ".", "source", "python3",
                            "/bin/sh", "/bin/bash",
                            "/usr/bin/python3"):
                        for arg in rest:
                            if arg in ("-c", "-lc") or \
                                    arg.startswith("-"):
                                continue
                            target = resolve(arg.strip("\"'"))
                            if target is not None and \
                                    not target.startswith("AMBIGUOUS:"):
                                edges.append((rel, target))
                            break
                _, inner_spans, _, _ = sh_split_top(scan_value)
                pending.extend(inner for inner in inner_spans
                               if inner.strip())
            continue
        if not SCRIPT_LITERAL_RE.search(value):
            continue
        target = resolve(value)
        if target is None:
            # Bare-basename prose is not a path; anything else
            # script-like that resolves nowhere is unresolved (unless
            # a temp binding in the same chunk builds that name: a
            # generated stub executed by basename with cwd=temp).
            whole = value.strip()
            if "/" not in whole and not SCRIPT_LITERAL_RE.fullmatch(
                    whole):
                continue
            chunk = chunk_at(span_start)
            temp_names_hit = {
                os.path.basename(path)
                for _, bchunk, _, path, temp in bindings
                if temp and (bchunk == chunk or bchunk == -1)}
            if whole in temp_names_hit:
                continue
            unresolved.append((rel, line, value[:80]))
        elif target.startswith("AMBIGUOUS:"):
            unresolved.append((rel, line, target))
        else:
            edges.append((rel, target))
    # Scrubbed roots: cleared windows launching scripts (but a
    # keep-coverage chain is not a scrub; `env_remove` of other
    # variables preserves the profile variable and is not a scrub
    # either). Interpreter programs read from in-window literals
    # (blanked text holds no string contents).
    for start, end in windows:
        chunk = "".join(blanked)[start:end]
        if "env_clear_keep_coverage" in chunk:
            continue
        if "env_clear" not in chunk:
            continue
        programs = {value for value, span_start, span_end in literals
                    if span_start >= start and span_end <= end}
        if not (programs & RS_INTERPRETERS):
            continue
        for _, span_start, span_end in literals:
            if span_start >= start and span_end <= end:
                value = text[span_start:span_end]
                inner = value.strip("\"")
                if SCRIPT_LITERAL_RE.search(inner):
                    target = resolve(inner)
                    if target is not None \
                            and not target.startswith("AMBIGUOUS:"):
                        scrubbed.append(target)
        for name in set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", chunk)):
            path, temp = binding_for(name, start)
            if path is None:
                continue
            if temp:
                # A cleared chain executing a generated stub: the stub
                # content (rs-shebang rows) must be spawn-free, and the
                # launch needs a human verdict.
                line = text.count("\n", 0, start) + 1
                unresolved.append((rel, line, f"scrubbed-temp:{name}"))
                continue
            target = resolve(path)
            if target is not None \
                    and not target.startswith("AMBIGUOUS:"):
                scrubbed.append(target)
    # Generated scripts: string literals holding a shebang. One row
    # per literal (not per line: a multi-line raw script pins as a
    # whole); the program column carries the first line plus a hash
    # of the full literal so any content change trips the guard.
    blines = "".join(blanked).splitlines()
    shebangs = []
    for idx, (value, span_start, _) in enumerate(literals):
        if idx in consumed:
            # A `-c` body (python, handled as code): the shebang
            # inside it is a nested stub string, not a written file.
            continue
        if "#!/bin/sh" not in value and "#!/usr/bin/env" not in value:
            continue
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        shown = rs_unescape(text, span_start, value)
        first = next((line.strip() for line in shown.split("\n")
                      if line.strip()), "")
        number = text.count("\n", 0, span_start) + 1
        bol = text.rfind("\n", 0, span_start) + 1
        shebangs.append({
            "file": rel, "scope": rs_scope_at(blines, number),
            "line": number, "col": span_start - bol,
            "construct": "rs-shebang",
            "program": norm_expr(first, 60) + f" sha256:{digest}",
            "env": "-",
        })
    return edges, unresolved, scrubbed, shebangs + c_sites


ALWAYS_TEMP_VARS = {"TMPDIR", "TEMP", "TMP"}


def sh_temp_vars(text):
    """Shell vars holding generated-script paths.

    Assigned from mktemp, or heredoc-write targets (`> "$VAR/..." <<`).
    """
    found = set(ALWAYS_TEMP_VARS)
    for line in text.splitlines():
        stripped = strip_sh_comment(line)
        assign = SH_ASSIGN_RE.match(stripped)
        if assign and "mktemp" in assign.group(2):
            found.add(assign.group(1))
        for target in re.findall(r">\s*\"?\$([A-Za-z_][A-Za-z0-9_]*)"
                                 r"/[^\"'\s;|&]+\"?\s*<<", stripped):
            found.add(target)
    return found


def _sh_heredoc_delimiter(text, pos):
    """(delimiter, quoted) after a `<<` at `pos - 2`, else None.

    Accepts `<<-`, blanks, and `'...'`, `"..."`, `\\ ` quoting;
    any quoting makes the body inert (no expansion). Anything
    else is not a heredoc delimiter (an arithmetic shift, a
    `sed` program): the line then scans as plain shell, which
    over-reports (never hides) on a true exotic delimiter.
    """
    cursor = pos
    if text[cursor:cursor + 1] == "-":
        cursor += 1
    while text[cursor:cursor + 1] in (" ", "\t"):
        cursor += 1
    first = text[cursor:cursor + 1]
    if first in ("'", '"'):
        end = text.find(first, cursor + 1)
        if end < 0:
            return None
        name = text[cursor + 1:end]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            return None
        return (name, True)
    if first == "\\":
        cursor += 1
        first = text[cursor:cursor + 1]
        if not first or not re.match(r"[A-Za-z_]", first):
            return None
        end = cursor + 1
        while re.match(r"[A-Za-z0-9_]", text[end:end + 1]):
            end += 1
        return (text[cursor:end], True)
    match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[cursor:])
    if not match:
        return None
    return (match.group(0), False)


def sh_heredoc_opener(stripped):
    """(delimiter, quoted) for a real heredoc redirect, else None.

    The `<<` must sit in command context: outside quotes and
    outside `${...}`/`$((...))` words (a quoted `<<` in a `sed`
    program, or an arithmetic shift, never opens a heredoc).
    `<<<` is a herestring, never a heredoc. Array ranges are
    opaque, as in the splitter.
    """
    skip_to = {}
    for start, end in _sh_array_ranges(stripped):
        skip_to[start] = end
    # Quote/word frames; plain parens need no tracking (a `<<`
    # inside `(...)` is still a redirect).
    stack = []
    idx = 0
    while idx < len(stripped):
        if idx in skip_to:
            idx = skip_to[idx]
            continue
        char = stripped[idx]
        if stack and stack[-1] in ("'", '"'):
            quote = stack[-1]
            if char == "\\" and quote == '"':
                idx += 2
                continue
            if char == quote:
                stack.pop()
            elif quote == '"' and char == "$" and \
                    stripped[idx + 1:idx + 2] == "(":
                if stripped[idx + 1:idx + 3] == "((":
                    stack.append("arith")
                    idx += 3
                    continue
                stack.append("$(")
                idx += 2
                continue
            elif quote == '"' and char == "$" and \
                    stripped[idx + 1:idx + 2] == "{":
                stack.append("${")
                idx += 2
                continue
            elif quote == '"' and char == "`":
                stack.append("`")
            idx += 1
            continue
        if char in ("'", '"'):
            stack.append(char)
        elif char == "`":
            if stack and stack[-1] == "`":
                stack.pop()
            else:
                stack.append("`")
        elif char == "\\":
            idx += 2
            continue
        elif char == "$" and stripped[idx + 1:idx + 2] == "(":
            if stripped[idx + 1:idx + 3] == "((":
                stack.append("arith")
                idx += 3
                continue
            stack.append("$(")
            idx += 2
            continue
        elif char == "$" and stripped[idx + 1:idx + 2] == "{":
            stack.append("${")
            idx += 2
            continue
        elif char == ")" and stack and stack[-1] in ("$(", "arith"):
            stack.pop()
        elif char == "}" and stack and stack[-1] == "${":
            stack.pop()
        elif char == "<" and stripped[idx + 1:idx + 2] == "<" and \
                stripped[idx + 2:idx + 3] not in ("", "<"):
            if not stack or stack[-1] in ("$(", "`"):
                found = _sh_heredoc_delimiter(stripped, idx + 2)
                if found is not None:
                    return found
            idx += 2
            continue
        idx += 1
    return None


def sh_heredoc_substitutions(body):
    """([(offset, inner)], unbalanced) spans in an unquoted body.

    An unquoted heredoc body is data that expands: quotes and
    parens in it are literal text (verified: `<(...)` also
    stays literal in a body), but `$(...)` and backticks
    execute. Walk quote-blind for span opens; each span then
    parses with full shell tracking (quotes work inside
    `$(...)`). Backslash escapes `$`, backtick and backslash.
    `unbalanced` when a span never closes (fail-closed: the
    caller rows it).
    """
    spans = []
    unbalanced = False
    idx = 0
    while idx < len(body):
        char = body[idx]
        if char == "\\" and idx + 1 < len(body) and \
                body[idx + 1] in ("$", "`", "\\"):
            idx += 2
            continue
        opens_doll = char == "$" and \
            body[idx + 1:idx + 2] == "(" and \
            body[idx + 1:idx + 3] != "(("
        opens_tick = char == "`"
        if not opens_doll and not opens_tick:
            idx += 1
            continue
        _, inners, _, _ = sh_split_top(body[idx:])
        if not inners:
            unbalanced = True
            break
        inner = inners[0]
        width = 2 if opens_doll else 1
        close_at = idx + width + len(inner)
        expect = ")" if opens_doll else "`"
        if body[close_at:close_at + 1] != expect:
            unbalanced = True
            break
        if inner.strip():
            spans.append((idx, inner))
        idx = close_at + 1
    return (spans, unbalanced)


def sh_heredoc_bodies(joined):
    """(start, end, consumer, text, quoted) heredoc bodies.

    `joined` is join_continuations output; start/end are 1-based
    file lines (redirect .. delimiter, both inclusive) and text
    the body. Consumer is `python` when the redirect runs
    `python3 -`, `shell` when it runs `sh`/`bash` without a
    script target, else `data` (written files, patterns: an
    unquoted body still scans its substitution spans, a quoted
    one is inert and skipped).
    """
    bodies = []
    idx = 0
    while idx < len(joined):
        start, text = joined[idx]
        stripped = strip_sh_comment(text)
        opened = sh_heredoc_opener(stripped)
        if opened is None:
            idx += 1
            continue
        delimiter, quoted = opened
        consumer = "data"
        for segment in sh_command_words(stripped):
            words = sh_words(segment)
            head, rest = sh_effective_command(words, {})
            if head is None:
                continue
            base = os.path.basename(head)
            if base in ("python3", "/usr/bin/python3") and "-" in rest:
                consumer = "python"
            elif base in ("sh", "bash", "/bin/sh", "/bin/bash") \
                    and not any(arg.endswith((".sh", ".py"))
                                for arg in rest):
                consumer = "shell"
        end = idx + 1
        while end < len(joined) and joined[end][1].strip() != delimiter:
            end += 1
        if end < len(joined):
            end_line = joined[end][0]
        else:
            end_line = joined[-1][0]
        body = "\n".join(entry[1] for entry in joined[idx + 1:end])
        bodies.append((start, end_line, consumer, body, quoted))
        idx = end + 1
    return bodies


def resolve_script_edge(raw, from_rel=None, temp_vars=frozenset()):
    """A raw edge target to a repo path, ambiguous marker, or None.

    Strips up to two leading `$VAR/` segments (repo-root variables),
    then tries root-relative, caller-script-dir-relative and unique
    basename resolution. Targets under temp vars are generated at
    runtime (`GENERATED:`, skipped by the caller).
    """
    target = raw.strip()
    if ":" in target:
        # `cell:...` identifiers and similar: never filesystem paths.
        return "SKIP:" + target[:60]
    for _ in range(2):
        var = re.match(r"^\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)(?:\})?/",
                       target)
        if not var:
            break
        if var.group(1) in temp_vars:
            return "GENERATED:" + target
        target = target[var.end():]
    if target.startswith("$"):
        return None
    # Container-absolute repo paths (/src is the checkout mount).
    if target.startswith("/src/"):
        target = target[len("/src/"):]
    target = os.path.normpath(target)
    # Absolute temp paths are runtime-written, never repo files.
    if target.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        return "GENERATED:" + target[:80]
    # Build outputs and vendored inputs are not inventory.
    first = target.lstrip("/").split("/", 1)[0]
    if first in SKIP_DIRS or first.startswith("."):
        return "SKIP:build-output"
    if (ROOT / target).is_file():
        return target
    if from_rel is not None:
        here = os.path.normpath(str(Path(from_rel).parent / target))
        if not here.startswith("..") and (ROOT / here).is_file():
            return here
        anchor = Path(from_rel).parent
        while str(anchor) not in (".", ""):
            cand = os.path.normpath(str(anchor / target))
            if not cand.startswith("..") and (ROOT / cand).is_file():
                return cand
            anchor = anchor.parent
    base = os.path.basename(target)
    if "/" not in target and base.endswith((".py", ".sh")):
        found = basename_index().get(base, [])
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            return "AMBIGUOUS:" + base + " (qualify the path)"
    return None


def resolve_import(from_rel, module):
    """A dotted import to a repo .py path, or None when external."""
    if module.startswith("__file__:"):
        return resolve_script_edge(module[len("__file__:"):], from_rel)
    parts = module.split(".")
    candidates = []
    for base in ("tests", "scripts", "tools", "src", "crates", "examples"):
        candidates.append(
            str(Path(base, *parts).with_suffix(".py")))
        candidates.append(str(Path(base, *parts, "__init__.py")))
    # tests.python.X -> tests/python/X.py is covered by tests/X.py;
    # scripts.X -> scripts/X.py likewise.
    for cand in candidates:
        if (ROOT / cand).is_file():
            return cand
    # A single-segment module in a subdirectory of a base
    # (`deprecated_probe` in src/records, imported after a sys.path
    # insert): unique basename match, else ambiguity/None.
    if len(parts) == 1:
        found = basename_index().get(parts[0] + ".py", [])
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            return "AMBIGUOUS:" + parts[0] + " (sys.path import)"
    return None


def collect():
    """Walk the tree; return the full inventory object."""
    sites = []
    edges = set()
    imports = set()
    spawn_free = {}
    scrubbed_roots = set()
    unresolved = []
    llvm_scrubs = []
    preexec_clashes = []
    files = {"py": 0, "sh": 0, "rs": 0}
    scanned = []
    for rel, full in iter_sources():
        kind = source_kind(full.name, full)
        assert kind is not None, f"unscanned source: {rel}"
        scanned.append(rel)
        if kind == "unknown":
            # A `#!` line naming no mappable interpreter: the file
            # executes (the kernel dispatches it) but no classifier
            # reads it — a typed row, never silence.
            sites.append({
                "file": rel, "scope": "<top>", "line": 1,
                "col": 0, "construct": "unknown-interpreter",
                "program": "-", "env": "-",
            })
            spawn_free[rel] = False
            continue
        if kind == "py":
            files["py"] += 1
            facts = py_facts(rel, full)
            if facts is None or isinstance(facts, dict):
                # Unreadable/unparseable files pin rows (fail-closed:
                # a skipped file hides every site inside it).
                construct = "py-unreadable" if facts is None \
                    else "py-unparseable"
                sites.append({
                    "file": rel, "scope": "<module>", "line": 0,
                    "col": 0, "construct": construct, "program": "-",
                    "env": "-",
                })
                spawn_free[rel] = False
                continue
            sites.extend(facts.sites)
            spawn_free[rel] = not facts.spawn
            for kind, raw in facts.edges:
                target = resolve_script_edge(raw, rel)
                if target is None:
                    if kind == "path":
                        # A resolved join naming no file: typo or a new
                        # layout; review it.
                        unresolved.append([rel, 0, raw[:80]])
                    # Else a data const (suite name, flag value): silent.
                    continue
                if target.startswith("AMBIGUOUS:"):
                    unresolved.append([rel, 0, target])
                elif target.startswith(("GENERATED:", "SKIP:")):
                    continue
                else:
                    edges.add((rel, target))
            for module, _ in facts.imports:
                target = resolve_import(rel, module)
                if target is not None and not target.startswith(
                        "AMBIGUOUS:"):
                    imports.add((rel, target))
            if facts.has_environ_clear and facts.preexec_exprs:
                preexec_clashes.append(rel)
        elif kind == "sh":
            files["sh"] += 1
            try:
                text = full.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                sites.append({
                    "file": rel, "scope": "<top>", "line": 0,
                    "col": 0, "construct": "sh-unreadable", "program": "-",
                    "env": "-",
                })
                spawn_free[rel] = False
                continue
            file_sites, file_edges = sh_sites_and_edges(rel, text)
            temp_vars = sh_temp_vars(text)
            for number, func, construct, program, env in file_sites:
                if construct in ("sh-unset-llvm", "sh-unexport-llvm",
                                 "sh-env-u-llvm"):
                    llvm_scrubs.append(
                        {"file": rel, "line": number, "text": program})
                sites.append({
                    "file": rel, "scope": func, "line": number, "col": 0,
                    "construct": construct, "program": program, "env": env,
                })
            for _, target in file_edges:
                resolved = resolve_script_edge(target, rel, temp_vars)
                if resolved is None:
                    unresolved.append([rel, 0, target[:80]])
                elif resolved.startswith("AMBIGUOUS:"):
                    unresolved.append([rel, 0, resolved])
                elif resolved.startswith(("GENERATED:", "SKIP:")):
                    continue
                else:
                    edges.add((rel, resolved))
        elif kind == "rs":
            files["rs"] += 1
            try:
                full.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                sites.append({
                    "file": rel, "scope": "<top>", "line": 0,
                    "col": 0, "construct": "rs-unreadable", "program": "-",
                    "env": "-",
                })
                continue
            file_edges, file_unresolved, file_scrubbed, shebangs = \
                rs_facts(rel, full)
            for edge in file_edges:
                edges.add(edge)
            for entry in file_unresolved:
                unresolved.append(list(entry))
            for target in file_scrubbed:
                scrubbed_roots.add(target)
            sites.extend(shebangs)
    # Occurrence indices per (file, scope), in source order.
    sites.sort(key=lambda row: (row["file"], row["scope"], row["line"],
                                row["col"]))
    counters = {}
    for row in sites:
        key = (row["file"], row["scope"])
        row["occurrence"] = counters.get(key, 0)
        counters[key] = counters.get(key, 0) + 1
    sites.sort(key=lambda row: (row["file"], row["scope"],
                                row["occurrence"]))
    return {
        "sites": sites,
        "edges": sorted(edges),
        "imports": sorted(imports),
        "spawn_free": spawn_free,
        "scrubbed_roots": sorted(scrubbed_roots),
        "unresolved": sorted(unresolved),
        "llvm_scrubs": llvm_scrubs,
        "preexec_clashes": sorted(preexec_clashes),
        "files": files,
        "scanned": sorted(scanned),
    }


CANARIES = []


def canary(name):
    def attach(func):
        CANARIES.append((name, func))
        return func
    return attach


@canary("py-run-env")
def _c_py_run_env():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['true'], env=os.environ.copy())\n")
    visitor.visit(visitor.tree)
    assert len(visitor.sites) == 1, visitor.sites
    assert visitor.sites[0]["construct"] == "run-env"
    assert visitor.sites[0]["env"] == "os.environ.copy() => inherit/ok", \
        visitor.sites


@canary("py-env-shapes")
def _c_py_envshapes():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f():\n"
                      "    a = os.environ.copy()\n"
                      "    a['X'] = '1'\n"
                      "    subprocess.run(['t'], env=a)\n"
                      "    b = {'A': '1'}\n"
                      "    subprocess.run(['t'], env=b)\n"
                      "    c = {'LLVM_PROFILE_FILE': 'x', 'A': '1'}\n"
                      "    subprocess.run(['t'], env=c)\n"
                      "    subprocess.run(['t'], env=None)\n"
                      "    subprocess.run(['t'], env=os.environ)\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs == ["a => inherit/ok", "b => rebuilt/no",
                    "c => rebuilt/ok", "None => inherit/ok",
                    "os.environ => inherit/ok"], envs


@canary("py-env-del-rows")
def _c_py_envdel():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f(env):\n"
                      "    env = os.environ.copy()\n"
                      "    del env['LLVM_PROFILE_FILE']\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    env['LLVM_PROFILE_FILE'] = 'x'\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    env.pop('LLVM_PROFILE_FILE')\n"
                      "    env['LLVM_PROFILE_FILE'] = None\n"
                      "    env.clear()\n"
                      "    subprocess.run(['t'], env=env)\n")
    visitor.visit(visitor.tree)
    kinds = [(site["construct"], site["env"]) for site in visitor.sites]
    assert kinds == [
        ("env-del-llvm", "-"), ("run-env", "env => inherit/no"),
        ("run-env", "env => inherit/ok"), ("env-del-llvm", "-"),
        ("env-del-llvm", "-"), ("env-clear", "-"),
        ("run-env", "env => inherit/no")], kinds


@canary("py-env-dynamic-unknown")
def _c_py_envdyn():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f(env, key):\n"
                      "    env = os.environ.copy()\n"
                      "    del env[key]\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    env.update(other)\n"
                      "    subprocess.run(['t'], env=env)\n")
    visitor.visit(visitor.tree)
    kinds = [(site["construct"], site["env"]) for site in visitor.sites]
    assert kinds == [
        ("env-del-dynamic", "-"), ("run-env", "env => inherit/unknown"),
        ("run-env", "env => inherit/unknown")], kinds


@canary("py-env-opaque")
def _c_py_envopaque():
    visitor = PyScope("c.py", "import subprocess\n"
                      "def f(env):\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    g = clean_cargo_env()\n"
                      "    subprocess.run(['t'], env=g)\n"
                      "    h = env\n"
                      "    subprocess.run(['t'], env=h)\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs == ["env => opaque/unknown", "g => opaque/unknown",
                    "h => opaque/unknown"], envs


@canary("py-env-update-heal")
def _c_py_envheal():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f():\n"
                      "    env = {'A': '1'}\n"
                      "    env.update(os.environ)\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    env2 = {'A': '1'}\n"
                      "    env2.setdefault('LLVM_PROFILE_FILE', 'x')\n"
                      "    subprocess.run(['t'], env=env2)\n"
                      "    env2 |= {'B': '2'}\n"
                      "    subprocess.run(['t'], env=env2)\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs == ["env => inherit/ok", "env2 => rebuilt/ok",
                    "env2 => rebuilt/ok"], envs


@canary("py-env-dict-kwargs")
def _c_py_envdictkw():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "subprocess.run(['t'], env=dict(os.environ, A='1'))\n"
                      "subprocess.run(['t'], env=dict(os.environ,\n"
                      "    LLVM_PROFILE_FILE=None))\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs[0].endswith("=> inherit/ok"), envs
    assert envs[1].endswith("=> inherit/no"), envs


@canary("py-env-seed-gated")
def _c_py_envgate():
    visitor = PyScope("c.py", "import subprocess\n"
                      "def f():\n"
                      "    cells = {}\n"
                      "    cells.pop(0)\n"
                      "    state = {'a': 1}\n"
                      "    del state['a']\n"
                      "    args = ['x']\n"
                      "    args.pop(0)\n"
                      "    subprocess.run(['t'])\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [], visitor.sites


@canary("py-env-branches")
def _c_py_envbranch():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f(cond):\n"
                      "    env = {'A': '1'}\n"
                      "    if cond:\n"
                      "        env['LLVM_PROFILE_FILE'] = 'x'\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    if cond:\n"
                      "        env = os.environ.copy()\n"
                      "    else:\n"
                      "        env = {'B': '2'}\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "    env = os.environ.copy()\n"
                      "    subprocess.run(['t'], env=env)\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs == ["env => rebuilt/unknown", "env => opaque/unknown",
                    "env => inherit/ok"], envs


@canary("py-env-param-rebind")
def _c_py_envparam():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "def f(env):\n"
                      "    env = os.environ.copy()\n"
                      "    subprocess.run(['t'], env=env)\n"
                      "def g(env, cond):\n"
                      "    if cond:\n"
                      "        env = os.environ.copy()\n"
                      "    subprocess.run(['t'], env=env)\n")
    visitor.visit(visitor.tree)
    envs = [site["env"] for site in visitor.sites]
    assert envs == ["env => inherit/ok", "env => opaque/unknown"], envs


@canary("py-env-attr")
def _c_py_envattr():
    visitor = PyScope("c.py", "import subprocess\n"
                      "class T:\n"
                      "    def run(self):\n"
                      "        self.env.pop('LLVM_PROFILE_FILE')\n"
                      "        subprocess.run(['t'], env=self.env)\n"
                      "        self.data.pop(0)\n")
    visitor.visit(visitor.tree)
    kinds = [(site["construct"], site["env"]) for site in visitor.sites]
    assert kinds == [("env-del-llvm", "-"),
                     ("run-env", "self.env => opaque/unknown")], kinds


@canary("py-no-env-silent")
def _c_py_no_env():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['true'])\n"
                      "subprocess.Popen('x', shell=True)\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [], visitor.sites
    assert visitor.spawn


@canary("py-string-call-silent")
def _c_py_string():
    visitor = PyScope("c.py", "code = \"subprocess.run(x, env=y)\"\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [] and not visitor.spawn


@canary("py-execve-env")
def _c_py_execve():
    visitor = PyScope("c.py", "import os\n"
                      "os.execve(p, a, {'A': 'b'})\n"
                      "os.execv(p, a)\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic", "exec-ve", "run-dynamic"], visitor.sites


@canary("py-environ-mutations")
def _c_py_environ():
    visitor = PyScope("c.py", "import os\n"
                      "os.environ.clear()\n"
                      "os.environ.pop('LLVM_PROFILE_FILE')\n"
                      "os.environ.pop('HOME', None)\n"
                      "os.environ.pop(dynamic)\n"
                      "del os.environ['LLVM_PROFILE_FILE']\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "environ-clear", "environ-del-llvm", "environ-del-dynamic",
        "environ-del-llvm"], visitor.sites


@canary("py-mock-clear")
def _c_py_mock():
    visitor = PyScope("c.py", "import mock, os\n"
                      "with mock.patch.dict(os.environ, clean, clear=True):\n"
                      "    pass\n"
                      "with mock.patch.dict(os.environ, {'A': 'b'}):\n"
                      "    pass\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == ["mock-clear"]


@canary("py-preexec")
def _c_py_preexec():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.Popen(a, preexec_fn=f)\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic", "preexec-fn"], visitor.sites
    assert visitor.sites[1]["program"] == "f", visitor.sites
    assert visitor.preexec_exprs


@canary("py-async-env")
def _c_py_async():
    visitor = PyScope("c.py", "import asyncio\n"
                      "await asyncio.create_subprocess_exec(p, env=e)\n"
                      "await asyncio.create_subprocess_exec(p)\n")
    visitor.visit(visitor.tree)
    # Without env= the call still spawns (fail-closed row).
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic", "async-exec-env", "run-dynamic",
        "async-exec-env"], visitor.sites


@canary("py-const-path")
def _c_py_const():
    visitor = PyScope("tests/python/c.py", "ROOT = Path(__file__).parents[2]\n"
                      "FIX = ROOT / 'scripts' / 'x.sh'\n"
                      "import subprocess\n"
                      "subprocess.run(['sh', str(FIX)], env=os.environ)\n")
    visitor.visit(visitor.tree)
    assert visitor.const_paths.get("FIX") == "./scripts/x.sh", \
        visitor.const_paths


@canary("py-imports")
def _c_py_imports():
    visitor = PyScope("c.py", "import subprocess\n"
                      "from tests.python import helper\n"
                      "import runpy\n")
    visitor.visit(visitor.tree)
    assert ("tests.python", 2) in visitor.imports, visitor.imports


@canary("py-program-position")
def _c_py_position():
    visitor = PyScope("c.py", "import subprocess, sys\n"
                      "subprocess.run([sys.executable, 'x.py', 'y.py'])\n"
                      "subprocess.run(['git', 'add', 'z.py'])\n"
                      "subprocess.run([dynamic, 'w.py'])\n")
    visitor.visit(visitor.tree)
    kinds = [(kind, value) for kind, value in visitor.edges]
    assert ("const", "x.py") in kinds, kinds
    assert not any(value in ("y.py", "z.py", "w.py")
                   for _, value in kinds), kinds
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites


@canary("py-c-body")
def _c_py_cbody():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['python3', '-c', 'import os'])\n"
                      "subprocess.run(['python3', '-c', CODE])\n"
                      "subprocess.run(['python3', '-c', 'import subprocess'])\n"
                      "subprocess.run(['sh', '-c', 'x.sh'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic", "run-dynamic"], visitor.sites
    assert ("const", "x.sh") in visitor.edges, visitor.edges


@canary("py-c-local-body")
def _c_py_clocal():
    visitor = PyScope("c.py", "import subprocess\n"
                      "def f():\n"
                      "    script = 'import time'\n"
                      "    subprocess.run(['python3', '-c', script])\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [], visitor.sites


@canary("py-local-scope-keyed")
def _c_py_localscope():
    visitor = PyScope("c.py", "import subprocess\n"
                      "def f():\n"
                      "    code = 'import os'\n"
                      "    subprocess.run(['python3', '-c', code])\n"
                      "def g():\n"
                      "    code = 'import subprocess'\n"
                      "    subprocess.run(['python3', '-c', code])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites
    assert visitor.sites[0]["scope"] == "g", visitor.sites


@canary("py-m-module")
def _c_py_mmodule():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['python3', '-m', 'tests.python.tool'])\n"
                      "subprocess.run(['python3', '-m', 'not a module'])\n")
    visitor.visit(visitor.tree)
    assert ("tests.python.tool", 2) in visitor.imports, visitor.imports
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites


@canary("py-const-ftring-join")
def _c_py_fstrjoin():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "LANE = 'tools'\n"
                      "A = f'{LANE}/x.py'\n"
                      "B = os.path.join(LANE, 'y.py')\n"
                      "C = LANE + '/z.py'\n"
                      "D = f'{unknown}/w.py'\n"
                      "subprocess.run(['python3', A])\n"
                      "subprocess.run(['python3', B])\n"
                      "subprocess.run(['python3', C])\n"
                      "subprocess.run(['python3', D])\n")
    visitor.visit(visitor.tree)
    kinds = sorted(value for _, value in visitor.edges)
    assert kinds == ["tools/x.py", "tools/y.py", "tools/z.py"], kinds
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites


@canary("py-self-const")
def _c_py_selfconst():
    visitor = PyScope("c.py", "import subprocess\n"
                      "class T:\n"
                      "    TOOL = 't.sh'\n"
                      "    def run(self):\n"
                      "        subprocess.run(['sh', self.TOOL])\n")
    visitor.visit(visitor.tree)
    assert ("path", "t.sh") in visitor.edges, visitor.edges


@canary("sh-env-i")
def _c_sh_envi():
    sites, _ = sh_sites_and_edges("c.sh", "VAR=x env -i A=b cmd arg\n")
    assert [site[2] for site in sites] == ["sh-env-i"], sites


@canary("sh-sudo-family")
def _c_sh_sudo():
    sites, _ = sh_sites_and_edges(
        "c.sh", "sudo -n true\n"
        "timeout --signal=KILL 5 sudo -n python3 x\n"
        "su -c 'id'\n"
        "runuser -u nobody -- id\n"
        "setpriv --reuid=1 true\n"
        "VAR=x chroot /jail true\n")
    assert [site[2] for site in sites] == [
        "sh-sudo", "sh-sudo", "sh-su", "sh-runuser", "sh-setpriv",
        "sh-chroot"], sites


@canary("sh-sudo-var")
def _c_sh_sudovar():
    sites, _ = sh_sites_and_edges("c.sh", "SUDO=\"sudo -n\"\n"
                                  "$SUDO true\n"
                                  "SELFTEST=1 SUDO=\n")
    assert [site[2] for site in sites] == ["sh-sudo-var"], sites


@canary("sh-negatives")
def _c_sh_neg():
    sites, edges = sh_sites_and_edges(
        "c.sh", "# sudo -n true\n"
        "echo sudo\n"
        "case $x in\n"
        "sudo) exit 0 ;;\n"
        "esac\n"
        "fake-sudo.py --help\n"
        "sh -c 'sudo true'\n")
    # The constant -c body still counts.
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    assert edges == []


@canary("sh-edges")
def _c_sh_edges():
    _, edges = sh_sites_and_edges("c.sh", ". scripts/lib.sh\n"
                                  "sh scripts/x.sh --self-test\n"
                                  "python3 -I scripts/y.py\n")
    assert sorted(target for _, target in edges) == [
        "scripts/lib.sh", "scripts/x.sh", "scripts/y.py"], edges


@canary("sh-llvm-flat")
def _c_sh_llvm():
    sites, _ = sh_sites_and_edges("c.sh", "unset LLVM_PROFILE_FILE\n"
                                  "env -u LLVM_PROFILE_FILE cmd\n"
                                  "export -n LLVM_PROFILE_FILE\n"
                                  "unset OTHER\n"
                                  "env -u OTHER cmd\n")
    assert [site[2] for site in sites] == [
        "sh-unset-llvm", "sh-env-u-llvm", "sh-unexport-llvm"], sites


@canary("rs-window")
def _c_rs_window():
    _, literals_here = rs_blank("run_ok(\n    \"python3\",\n"
                                "    &[\"-I\", \"scripts/x.py\"],\n);\n")
    out, _ = rs_blank("run_ok(\n    \"python3\",\n"
                      "    &[\"-I\", \"scripts/x.py\"],\n);\n")
    windows = rs_execution_windows(out)
    assert len(windows) == 1
    start, end = windows[0]
    spans = [span for _, span, _ in
             [(v, s, e) for v, s, e in literals_here]]
    assert spans and all(start <= span < end for span in spans), spans


@canary("rs-static-silent")
def _c_rs_static():
    text = "let t = read(\"scripts/x.py\");\n" \
        "assert!(t.contains(\"y.py\"));\n" \
        "// run_ok(\"python3\", &[\"z.py\"])\n"
    out, _ = rs_blank(text)
    assert rs_execution_windows(out) == []


@canary("rs-indirection")
def _c_rs_indirection():
    text = "fn a() {\n" \
        "let test = repo.join(\"tests/python/t.py\");\n" \
        "let out = run_ok(\"python3\", &[\"-I\", test.to_str().unwrap()]);\n" \
        "}\n" \
        "fn b() {\n" \
        "let test = repo.join(\"tests/python/u.py\");\n" \
        "}\n"
    out, _ = rs_blank(text)
    bindings, _ = rs_indirection_bindings(text, out, rs_fn_chunks(out))
    paths = {(chunk, name): (path, temp)
             for _, chunk, name, path, temp in bindings}
    assert paths.get((0, "test")) == ("tests/python/t.py", False), paths
    assert paths.get((1, "test")) == ("tests/python/u.py", False), paths


@canary("rs-temp-binding")
def _c_rs_temp():
    text = "let stub = scratch.path.join(\"hang.sh\");\n"
    out, _ = rs_blank(text)
    bindings, _ = rs_indirection_bindings(text, out, rs_fn_chunks(out))
    paths = {(chunk, name): (path, temp)
             for _, chunk, name, path, temp in bindings}
    assert paths.get((-1, "stub")) == ("hang.sh", True), paths


@canary("rs-c-arg-literal")
def _c_rs_carg():
    text = ("fn a() {\n"
            "let out = Command::new(\"python3\").arg(\"-c\")"
            ".arg(\"import os\\nprint(1)\").output();\n"
            "}\n")
    out, literals = rs_blank(text)
    windows = rs_execution_windows(out)
    assert len(windows) == 1, windows
    chunk_at = rs_fn_chunks(out)
    _, code = rs_indirection_bindings(text, out, chunk_at)
    sites, edges, consumed = rs_c_bodies(
        "c.rs", text, out, literals, windows, chunk_at, code)
    assert sites == [], sites
    assert edges == [], edges
    assert len(consumed) == 1, consumed


@canary("rs-c-format-body")
def _c_rs_cformat():
    text = ("fn a() {\n"
            "let out = Command::new(\"python3\").arg(\"-c\")"
            ".arg(format!(\"import sys\\nsys.path.insert(0, {root:?})"
            "\\nprint(1)\"));\n"
            "}\n")
    out, literals = rs_blank(text)
    windows = rs_execution_windows(out)
    assert len(windows) == 1, windows
    chunk_at = rs_fn_chunks(out)
    _, code = rs_indirection_bindings(text, out, chunk_at)
    sites, edges, consumed = rs_c_bodies(
        "c.rs", text, out, literals, windows, chunk_at, code)
    assert sites == [], sites
    assert len(consumed) == 1, consumed


@canary("rs-c-name-import")
def _c_rs_cname():
    text = ("fn a() {\n"
            "let driver = r#\"import python.json_signal_lifetime_probe\n"
            "print(1)\"#;\n"
            "let out = run_ok(\"python3\", &[\"-c\", driver]);\n"
            "}\n")
    out, literals = rs_blank(text)
    windows = rs_execution_windows(out)
    assert len(windows) == 1, windows
    chunk_at = rs_fn_chunks(out)
    _, code = rs_indirection_bindings(text, out, chunk_at)
    sites, edges, _ = rs_c_bodies(
        "c.rs", text, out, literals, windows, chunk_at, code)
    assert sites == [], sites
    assert ("c.rs", "tests/python/json_signal_lifetime_probe.py") in edges, \
        edges


@canary("rs-class-edge")
def _c_rs_classedge():
    text = ("fn a() {\n"
            "let out = run_ok(\"python3\", &[\"-I\", test, "
            "\"DiscoveryApiTests.test_candidate_only_api_contract\"]);\n"
            "}\n")
    with tempfile.TemporaryDirectory() as tmp:
        full = Path(tmp) / "c.rs"
        full.write_text(text, encoding="utf-8")
        edges, unresolved, _, _ = rs_facts("c.rs", full)
    assert ("c.rs", "tests/python/test_receipt_discovery_api.py") in edges, \
        edges
    assert unresolved == [], unresolved


@canary("rs-c-consumed-not-path")
def _c_rs_consumed():
    text = ("fn a() {\n"
            "let out = Command::new(\"python3\").arg(\"-c\")"
            ".arg(\"import sys\\nrun('scripts/x.py')\");\n"
            "}\n")
    with tempfile.TemporaryDirectory() as tmp:
        full = Path(tmp) / "c.rs"
        full.write_text(text, encoding="utf-8")
        edges, unresolved, _, sites = rs_facts("c.rs", full)
    assert unresolved == [], unresolved
    assert edges == [], edges
    text = ("fn a() {\n"
            "let out = Command::new(\"python3\").arg(\"-c\")"
            ".arg(\"open('s.sh','w').write('#!/bin/sh\\\\nexit 0\\\\n')\");\n"
            "}\n")
    with tempfile.TemporaryDirectory() as tmp:
        full = Path(tmp) / "c.rs"
        full.write_text(text, encoding="utf-8")
        _, _, _, sites = rs_facts("c.rs", full)
    assert sites == [], sites


@canary("rs-raw-code-binding")
def _c_rs_rawbind():
    text = "fn a() {\n" \
        "let driver = r#\"import sys\\nprint(1)\"#;\n" \
        "let body = \"import os\";\n" \
        "}\n"
    out, _ = rs_blank(text)
    _, code = rs_indirection_bindings(text, out, rs_fn_chunks(out))
    bound = {name: literal for _, _, name, literal in code}
    assert bound.get("driver") == "import sys\\nprint(1)", bound
    assert bound.get("body") == "import os", bound


@canary("rs-shebang-scope")
def _c_rs_shebang():
    text = "fn maker() {\n    let s = \"#!/bin/sh\\necho\";\n}\n"
    out, _ = rs_blank(text)
    assert rs_scope_at("".join(out).splitlines(), 2) == "maker"
    text = "impl Tool {\n    fn maker() {\n        let s = x;\n    }\n}\n"
    out, _ = rs_blank(text)
    assert rs_scope_at("".join(out).splitlines(), 3) == "Tool::maker"


@canary("rs-shebang-hash")
def _c_rs_shash():
    def rows(body):
        text = "fn a() {\n    let s = r#\"" + body + "\"#;\n}\n"
        with tempfile.TemporaryDirectory() as tmp:
            full = Path(tmp) / "c.rs"
            full.write_text(text, encoding="utf-8")
            _, _, _, sites = rs_facts("c.rs", full)
        return [row for row in sites
                if row["construct"] == "rs-shebang"]
    one = rows("#!/bin/sh\necho one\n")
    two = rows("#!/bin/sh\necho two\n")
    assert len(one) == 1 and len(two) == 1, (one, two)
    # Same first line, different later content: the hash must differ.
    assert one[0]["program"] != two[0]["program"], one
    assert "sha256:" in one[0]["program"], one


@canary("rs-scope-deep")
def _c_rs_deep():
    filler = "".join(f"    let v{i} = g({i});\n\n" for i in range(40))
    text = ("fn outer() {\n" + filler + "    let s = x;\n}\n"
            "fn next() {\n    let t = y;\n}\n")
    out, _ = rs_blank(text)
    blines = "".join(out).splitlines()
    assert rs_scope_at(blines, 82) == "outer", rs_scope_at(blines, 82)
    assert rs_scope_at(blines, 85) == "next", rs_scope_at(blines, 85)


@canary("rs-unescape")
def _c_rs_unescape():
    text = 'let a = "x\\n\\"q\\"";\nlet b = r"x\\n";\n'
    _, literals = rs_blank(text)
    assert len(literals) == 2, literals
    assert rs_unescape(text, literals[0][1], literals[0][0]) == \
        'x\n"q"', literals
    assert rs_unescape(text, literals[1][1], literals[1][0]) == \
        "x\\n", literals
    text = 'let c = "a\\\n   b";\n'
    _, literals = rs_blank(text)
    assert rs_unescape(text, literals[0][1], literals[0][0]) == "ab", \
        literals


@canary("rs-join-chain")
def _c_rs_join():
    text = "fn a() {\n" \
        "let s = manifest.join(\"scripts\").join(\"c.py\");\n" \
        "}\n"
    out, _ = rs_blank(text)
    bindings, _ = rs_indirection_bindings(text, out, rs_fn_chunks(out))
    paths = {(chunk, name): (path, temp)
             for _, chunk, name, path, temp in bindings}
    assert paths.get((0, "s")) == ("scripts/c.py", False), paths


@canary("sh-heredoc-python")
def _c_sh_heredoc():
    sites, _ = sh_sites_and_edges(
        "c.sh", "python3 -I - \"$1\" <<'PY'\n"
        "import os, subprocess\n"
        "subprocess.run(['x'], env=os.environ)\n"
        "sudo = 1\n"
        "PY\n"
        "echo done\n")
    assert [(site[1], site[2]) for site in sites] == [
        ("<top>", "run-env")], sites


@canary("sh-heredoc-edges")
def _c_sh_heredoc_edges():
    _, edges = sh_sites_and_edges(
        "c.sh", "python3 - <<'PY'\n"
        "import subprocess, sys\n"
        "import helper_mod\n"
        "subprocess.run([sys.executable, 'tool.py'])\n"
        "PY\n")
    assert all(isinstance(target, str) for _, target in edges), edges
    assert ("c.sh", "tool.py") in edges, edges


@canary("sh-heredoc-data-skipped")
def _c_sh_heredoc_data():
    sites, _ = sh_sites_and_edges("c.sh", "cat > \"$OUT/x.py\" <<'PY'\n"
                                  "sudo = 1\n"
                                  "PY\n")
    assert sites == [], sites


@canary("resolve-import-subdir")
def _c_resolve_subdir():
    assert resolve_import(
        "src/records/mod.rs",
        "deprecated_probe") == "src/records/deprecated_probe.py"
    assert resolve_import("c.py", "os") is None


@canary("resolve-var-prefix")
def _c_resolve_var():
    assert resolve_script_edge(
        "$REPO/scripts/lib.sh", "scripts/x.sh",
        frozenset()) == "scripts/lib.sh"
    assert resolve_script_edge(
        "$WORK/gen.sh", "scripts/x.sh",
        frozenset({"WORK"})).startswith("GENERATED:")
    assert resolve_script_edge(
        "./journal-guest.sh", "scripts/check.sh",
        frozenset()) in ("scripts/journal-guest.sh", None)


@canary("py-sudo-direct")
def _c_py_sudo_direct():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['sudo', '-n', './tool.sh'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == ["py-sudo"], \
        visitor.sites
    assert visitor.sites[0]["program"] == "-n ./tool.sh", visitor.sites


@canary("py-sudo-runner-chain")
def _c_py_sudo_runner():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['timeout', '5', 'sudo', '-n', 'x'])\n"
                      "subprocess.run(['echo', 'sudo'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == ["py-sudo"], \
        visitor.sites


@canary("py-wrapper-family")
def _c_py_wrappers():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['setpriv', '--reuid=1', 'x'])\n"
                      "subprocess.run(['su', '-', 'c', 'x'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "py-setpriv", "py-su"], visitor.sites


@canary("py-runner-dynamic")
def _c_py_runner_dynamic():
    visitor = PyScope("c.py", "import subprocess\n"
                      "def f(args, files):\n"
                      "    subprocess.run(['timeout', '5', *args])\n"
                      "    subprocess.run(['ls', *files])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites
    assert visitor.sites[0]["program"] == "*args", visitor.sites


@canary("py-env-llvm")
def _c_py_env_llvm():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['env', 'LLVM_PROFILE_FILE=x', "
                      "'cmd'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "py-env-llvm"], visitor.sites
    assert visitor.sites[0]["program"] == "cmd", visitor.sites


@canary("py-env-u")
def _c_py_env_u():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['env', '-u', 'LLVM_PROFILE_FILE', "
                      "'a'])\n"
                      "subprocess.run(['env', '-u', 'OTHER', 'b'])\n"
                      "subprocess.run(['env', '-uLLVM_PROFILE_FILE', "
                      "'c'])\n")
    visitor.visit(visitor.tree)
    assert [(site["construct"], site["program"])
            for site in visitor.sites] == [
                ("py-env-u-llvm", "a"),
                ("py-env-u-llvm", "c")], visitor.sites


@canary("py-env-S")
def _c_py_env_s():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['env', '-S', 'sudo x'])\n"
                      "subprocess.run(['env', '-S', 'FOO=1 cmd'])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == ["sh-sudo"], \
        visitor.sites


@canary("py-env-i-single")
def _c_py_env_i_single():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run(['env', '-i', 'cmd', 'arg1'])\n")
    visitor.visit(visitor.tree)
    assert [(site["construct"], site["program"])
            for site in visitor.sites] == [("py-env-i", "cmd")], \
        visitor.sites


@canary("py-shell-string")
def _c_py_shell_string():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run('sudo ./x.sh', shell=True)\n"
                      "subprocess.run('env -i ./y', shell=True)\n"
                      "subprocess.run('sha256sum a >S', shell=True)\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "sh-sudo", "sh-env-i"], visitor.sites


@canary("py-sh-c-name-single")
def _c_py_sh_c_name():
    visitor = PyScope("c.py", "import subprocess\n"
                      "CMD = 'sudo x'\n"
                      "subprocess.run(['sh', '-c', CMD])\n"
                      "def f(dyn):\n"
                      "    subprocess.run(['sh', '-c', dyn])\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "sh-sudo", "run-dynamic"], visitor.sites
    assert visitor.edges == [], visitor.edges


@canary("py-async-noenv")
def _c_py_async_noenv():
    visitor = PyScope("c.py", "import asyncio\n"
                      "async def f():\n"
                      "    await asyncio.create_subprocess_exec('uptime')\n"
                      "    await asyncio.create_subprocess_shell('uptime')\n")
    visitor.visit(visitor.tree)
    assert [site["construct"] for site in visitor.sites] == [
        "async-exec-env", "async-exec-env"], visitor.sites


@canary("sh-llvm-prefix")
def _c_sh_llvm_prefix():
    sites, _ = sh_sites_and_edges("c.sh", "LLVM_PROFILE_FILE=x ./tool\n"
                                  "FOO=1 ./other\n")
    assert [site[2] for site in sites] == ["sh-env-llvm"], sites


@canary("py-fstring-const-edge")
def _c_py_fstring_edge():
    visitor = PyScope("c.py", "import subprocess, sys\n"
                      "LANE = 'crates/x'\n"
                      "CHECK = f'{LANE}/scripts/v.py'\n"
                      "subprocess.run([sys.executable, '-I', CHECK])\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [], visitor.sites
    assert ("path", "crates/x/scripts/v.py") in visitor.edges, \
        visitor.edges


@canary("py-sh-c-resolving-body-edge")
def _c_py_sh_c_resolve():
    visitor = PyScope("c.py", "import subprocess\n"
                      "RUNNER = './scripts/r.sh'\n"
                      "script = f'source \"{RUNNER}\" --help'\n"
                      "subprocess.run(['bash', '-c', script])\n")
    visitor.visit(visitor.tree)
    assert visitor.sites == [], visitor.sites
    assert ("path", "./scripts/r.sh") in visitor.edges, visitor.edges


@canary("sh-in-template")
def _c_sh_in():
    assert is_source_name("a.sh.in")
    assert is_source_name("a.sh")
    assert not is_source_name("a.module.in")
    sites, _ = sh_sites_and_edges("t/f.sh.in", "sudo -n true\n"
                                  "printf 'sudo\\n' >> @LOG@\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("py-spawn-clear-window")
def _c_py_spawn_window():
    # A spawn between environ.clear() and os.environ.update()
    # flips the file's spawn flag (the guard fails scrubbed
    # roots that can spawn).
    visitor = PyScope("c.py", "import os\n"
                      "os.environ.clear()\n"
                      "os.system('id')\n"
                      "os.environ.update(saved)\n")
    visitor.visit(visitor.tree)
    assert visitor.spawn, "clear/system/update must set spawn"
    assert visitor.has_environ_clear, visitor.has_environ_clear
    quiet = PyScope("d.py", "X = 1\n")
    quiet.visit(quiet.tree)
    assert not quiet.spawn, "pure code stays spawn-free"


@canary("py-runner-forward")
def _c_py_runner():
    visitor = PyScope("c.py", "import subprocess\n"
                      "class F:\n"
                      "    def command(self, argv, *, environment=None):\n"
                      "        return subprocess.run(argv, env=environment)\n"
                      "    def go(self, root):\n"
                      "        self.command(['/bin/sh',\n"
                      "                        str(root / 's/x.sh')])\n"
                      "        self.command(['git', 'add', 'y.py'])\n")
    visitor.visit(visitor.tree)
    assert ("const", "s/x.sh") in visitor.edges, visitor.edges
    # `s/x.sh` names no repo file, so the call site rows like any
    # computed program (a generated script is not silence); the
    # helper's own two rows still cover the spawn itself.
    assert [(site["scope"], site["construct"])
            for site in visitor.sites] == [
                ("F.command", "run-dynamic"),
                ("F.command", "run-env"),
                ("F.go", "run-dynamic")], visitor.sites


@canary("py-runner-real-edge")
def _c_py_runner_real():
    # A suffix resolving to a real repo file edges with no call-site
    # row (the release-seal fixture shape); the path is load-bearing
    # (renaming it fails this canary until re-pinned).
    visitor = PyScope("c.py", "import subprocess\n"
                      "class F:\n"
                      "    def command(self, argv, *, environment=None):\n"
                      "        return subprocess.run(argv, env=environment)\n"
                      "    def go(self, root):\n"
                      "        self.command(['/bin/sh',\n"
                      "                        str(root / 'scripts/lib.sh')])\n")
    visitor.visit(visitor.tree)
    assert ("const", "scripts/lib.sh") in visitor.edges, visitor.edges
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic", "run-env"], visitor.sites


@canary("py-runner-dynamic")
def _c_py_runner_dyn():
    # Dynamic argv through a runner: silent at the call site (the
    # helper's own rows cover the spawn), never a fake edge.
    visitor = PyScope("c.py", "import subprocess\n"
                      "class F:\n"
                      "    def command(self, argv):\n"
                      "        return subprocess.run(argv)\n"
                      "    def go(self, argv):\n"
                      "        self.command(argv)\n")
    visitor.visit(visitor.tree)
    assert visitor.edges == [], visitor.edges
    assert [site["construct"] for site in visitor.sites] == [
        "run-dynamic"], visitor.sites


@canary("py-runner-env-map")
def _c_py_runner_env():
    # The call site's env keyword maps through the runner
    # parameter into the row: the mapped expression shows (here
    # opaque, like the helper's own env row: runner kwargs are
    # not dataflow-tracked, so a human reviews the shape).
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "class F:\n"
                      "    def command(self, argv, *, environment=None):\n"
                      "        return subprocess.run(argv, env=environment)\n"
                      "    def go(self):\n"
                      "        env = dict(os.environ)\n"
                      "        self.command([tool()], environment=env)\n")
    visitor.visit(visitor.tree)
    dyn = [site for site in visitor.sites
           if site["construct"] == "run-dynamic"
           and site["line"] == 7]
    assert len(dyn) == 1, visitor.sites
    assert dyn[0]["env"] == "env => opaque/unknown", dyn


@canary("py-const-calls")
def _c_py_const_calls():
    visitor = PyScope("c.py", "import os, subprocess\n"
                      "from pathlib import Path\n"
                      "subprocess.run(['/bin/sh',\n"
                      "                  os.fspath(r / 'a/x.sh')])\n"
                      "subprocess.run(['/bin/sh',\n"
                      "                  os.path.join(r, 'b/y.sh')])\n"
                      "subprocess.run(['/bin/sh', str(p, 'utf-8')])\n")
    visitor.visit(visitor.tree)
    assert ("const", "a/x.sh") in visitor.edges, visitor.edges
    assert ("const", "b/y.sh") in visitor.edges, visitor.edges
    # Unresolving pieces edge-attempt but still row (generated or
    # missing scripts are not silence).
    assert [site["program"] for site in visitor.sites] == [
        "os.fspath(r / 'a/x.sh')",
        "os.path.join(r, 'b/y.sh')",
        "str(p, 'utf-8')"], visitor.sites
    assert not any(edge[1] == "utf-8" for edge in visitor.edges)
    visitor = PyScope("d.py", "import subprocess\n"
                      "subprocess.run([p.joinpath('c/z.sh')])\n"
                      "subprocess.run([Path('d/w.sh')])\n")
    visitor.visit(visitor.tree)
    assert ("const", "c/z.sh") in visitor.edges, visitor.edges
    assert ("const", "d/w.sh") in visitor.edges, visitor.edges
    assert len(visitor.sites) == 2, visitor.sites


@canary("sh-dynamic-python-edge")
def _c_sh_dyn_py():
    _sites, edges = sh_sites_and_edges(
        "c.sh", "\"$T4_TOOL_python3\" -I scripts/x.py --flag\n")
    assert ("c.sh", "scripts/x.py") in edges, edges
    _sites, edges = sh_sites_and_edges(
        "c.sh", "\"$T4_TOOL_python3\" --version\n")
    assert edges == [], edges


@canary("sh-dynamic-script")
def _c_sh_dyn_script():
    sites, _ = sh_sites_and_edges("c.sh", "sh \"$ENTRY\" --flag\n")
    assert [site[2] for site in sites] == ["sh-dynamic-script"], sites
    sites, _ = sh_sites_and_edges("c.sh", ". \"$ENV_FILE\"\n")
    assert [site[2] for site in sites] == ["sh-dynamic-script"], sites
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$T4_TOOL_python3\" -I \"$SCRIPT\"\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head",
                                           "sh-dynamic-script"], sites
    sites, _ = sh_sites_and_edges("c.sh", "sh \"$0\" --flag\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "sh -s\n")
    assert [site[2] for site in sites] == ["sh-dynamic-script"], sites
    sites, _ = sh_sites_and_edges("c.sh", "sh x.sh -s\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "python3 - \"$1\"\n")
    assert [site[2] for site in sites] == ["sh-dynamic-script"], sites
    sites, _ = sh_sites_and_edges("c.sh", "python3 - <<'PY'\nprint(1)\nPY\n")
    assert sites == [], sites


@canary("sh-dynamic-c-body")
def _c_sh_dyn_c():
    # Constant body behind a dynamic `-c` word: parsed as shell.
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$XARGS\" \"$SH\" -c 'sudo -n true'\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head",
                                           "sh-sudo"], sites
    # Expanding body behind a dynamic `-c` word: a typed row.
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$FLAGS\" \"$IMAGE\" -c \"$inner\"\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head",
                                           "sh-c-dynamic"], sites
    # A literal non-interpreter before `-c` still stays silent.
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$X\" ./tool -c file\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head"], sites


@canary("source-shebang-line")
def _c_shebang_line():
    cases = {
        b"#!/bin/sh\n": "sh",
        b"#!/bin/sh -eu\n": "sh",
        b"#!/bin/bash\n": "sh",
        b"#!/usr/bin/env bash\n": "sh",
        b"#!/usr/bin/env -S bash\n": "sh",
        b"#!/usr/bin/env python3\n": "py",
        b"#!/usr/bin/python3 -I\n": "py",
        b"#!/usr/bin/env -S python3 -I\n": "py",
        b"#!/usr/bin/perl\n": "unknown",
        b"#!\n": "unknown",
        b"#!/usr/bin/env\n": "unknown",
        b"#!\xff\xfe\n": "unknown",
        b"\xef\xbb\xbf#!/bin/sh\n": None,
        b"echo hi\n": None,
        b"\x7fELFabcdef": None,
        b"": None,
    }
    for first, want in cases.items():
        got = shebang_kind_of_line(first)
        assert got == want, (first, got, want)


@canary("source-kind-files")
def _c_source_kind():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "tool").write_text("#!/bin/sh\nenv -u LLVM_PROFILE_FILE true\n")
        (tmp / "plain").write_text("echo hi\n")
        (tmp / "run.py").write_text("print(1)\n")
        (tmp / "dangling").symlink_to(tmp / "missing")
        assert source_kind("tool", tmp / "tool") == "sh"
        assert source_kind("plain", tmp / "plain") is None
        assert source_kind("run.py", tmp / "run.py") == "py"
        assert source_kind("dangling", tmp / "dangling") is None
        sites, _ = sh_sites_and_edges(
            "tool", (tmp / "tool").read_text())
        assert [site[2] for site in sites] == ["sh-env-u-llvm"], sites


@canary("sh-exec-env-i")
def _c_sh_exec_envi():
    sites, _ = sh_sites_and_edges("c.sh", "exec env -i A=b sh x.sh\n")
    assert [site[2] for site in sites] == ["sh-env-i"], sites
    assert "sh x.sh" in sites[0][3], sites


@canary("sh-exec-sudo")
def _c_sh_exec_sudo():
    sites, _ = sh_sites_and_edges("c.sh", "exec sudo -n true\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-exec-var")
def _c_sh_exec_var():
    sites, _ = sh_sites_and_edges("c.sh", 'exec "$T" -i A=b sh x.sh\n')
    assert [site[2] for site in sites] == ["sh-dynamic-head"], sites


@canary("sh-exec-fd-silent")
def _c_sh_exec_fd():
    sites, _ = sh_sites_and_edges("c.sh", "exec 9>lock\n"
                                  "exec 3>&-\n"
                                  "exec\n")
    assert sites == [], sites


@canary("sh-exec-c")
def _c_sh_exec_c():
    sites, _ = sh_sites_and_edges("c.sh", "exec -c sudo x\n")
    assert [site[2] for site in sites] == ["sh-exec-c", "sh-sudo"], sites
    # Bare `exec -c` clears nothing in bash and errors in dash, but the
    # spelling varies by shell, so it stays a flagged row, never silent.
    sites, _ = sh_sites_and_edges("c.sh", "exec -c\n")
    assert [site[2] for site in sites] == ["sh-exec-c"], sites


@canary("sh-exec-unknown-opt")
def _c_sh_exec_unknown():
    sites, _ = sh_sites_and_edges("c.sh", "exec -Z foo\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head"], sites


@canary("sh-dynamic-heads")
def _c_sh_dynamic():
    sites, _ = sh_sites_and_edges(
        "c.sh", '"$T" -n true\n'
        "$T x\n"
        'exec "$@"\n'
        '"${A[@]}" x\n'
        '"$WORK/hammer" x\n'
        "LC_ALL=C \"$TSORT\" -z f\n")
    assert [site[2] for site in sites] == ["sh-dynamic-head"] * 6, sites
    assert sites[0][3].startswith('"$T"'), sites


@canary("sh-dynamic-negatives")
def _c_sh_dynamic_neg():
    sites, _ = sh_sites_and_edges(
        "c.sh", "starttime=$(awk '{ sub(/^[0-9]+ \\(.*\\) /, \"\");"
        ' split($0, tail, " "); print tail[20]; exit }\' /proc/$$/stat)\n'
        "$\n"
        '$"locale-string" x\n'
        "$'ansi' x\n")
    assert sites == [], sites


@canary("sh-quoted-sudo-var")
def _c_sh_qsudovar():
    sites, _ = sh_sites_and_edges("c.sh", "SUDO=\"sudo -n\"\n"
                                  "\"$SUDO\" true\n")
    assert [site[2] for site in sites] == ["sh-sudo-var"], sites


@canary("sh-backtick-env-i")
def _c_sh_backtick():
    sites, _ = sh_sites_and_edges("c.sh", "`env -i A=b sh x.sh`\n")
    assert [site[2] for site in sites] == ["sh-env-i"], sites


@canary("sh-command-layer")
def _c_sh_command():
    sites, _ = sh_sites_and_edges("c.sh", "command -v sudo\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "command sudo x\n"
                                  "command -p sudo y\n")
    assert [site[2] for site in sites] == ["sh-sudo"] * 2, sites


@canary("sh-builtin-layer")
def _c_sh_builtin():
    sites, _ = sh_sites_and_edges("c.sh", "builtin sudo\n"
                                  "command builtin sudo\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges(
        "c.sh", "builtin exec env -i A=b sh x.sh\n")
    assert [site[2] for site in sites] == ["sh-env-i"], sites


@canary("sh-nohup-nsenter")
def _c_sh_nohup():
    sites, _ = sh_sites_and_edges("c.sh", "nohup sudo x\n"
                                  "nsenter -t 1 -m sudo y\n")
    assert [site[2] for site in sites] == ["sh-sudo"] * 2, sites
    sites, _ = sh_sites_and_edges("c.sh", "nohup --help\n")
    assert sites == [], sites


@canary("sh-find-exec-script")
def _c_sh_find_sh():
    sites, edges = sh_sites_and_edges(
        "c.sh", "find . -exec sh gen.sh {} \\;\n")
    assert sites == [], sites
    assert [target for _, target in edges] == ["gen.sh"], edges


@canary("sh-xargs-script")
def _c_sh_xargs_sh():
    sites, edges = sh_sites_and_edges(
        "c.sh", "printf 'x\\0' | xargs -0 sh run.sh\n")
    assert sites == [], sites
    assert [target for _, target in edges] == ["run.sh"], edges


@canary("sh-c-body-edge")
def _c_sh_c_edge():
    sites, edges = sh_sites_and_edges("c.sh", "sh -c 'sh sub.sh'\n")
    assert sites == [], sites
    assert [target for _, target in edges] == ["sub.sh"], edges


@canary("sh-multiline-c-exec-row")
def _c_sh_multiline_c():
    sites, _ = sh_sites_and_edges("c.sh", "exec 3>&-\n"
                                  "kill -STOP \"$$\"\n"
                                  'exec "$1" "$2"\n')
    assert [(site[0], site[2]) for site in sites] == [
        (3, "sh-dynamic-head")], sites


@canary("sh-subshell-env-i")
def _c_sh_subshell_envi():
    sites, _ = sh_sites_and_edges("c.sh", "x=$(env -i A=b foo)\n")
    assert [site[2] for site in sites] == ["sh-env-i"], sites


@canary("sh-python-c-single")
def _c_sh_pyc():
    sites, edges = sh_sites_and_edges(
        "c.sh", "python3 -I -c 'import subprocess; "
        "subprocess.run([\"sudo\", \"x\"])'\n"
        "python3 -c 'x = 1' > out\n")
    assert [site[2] for site in sites] == ["py-sudo"], sites
    assert edges == [], edges


@canary("sh-python-c-unparseable")
def _c_sh_pyc_bad():
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c 'def broken(:'\n")
    assert [site[2] for site in sites] == ["sh-py-unparseable"], sites


@canary("sh-python-c-multi")
def _c_sh_pyc_multi():
    sites, _ = sh_sites_and_edges("c.sh", "python3 -I -c '\n"
                                  "import subprocess\n"
                                  "subprocess.run([\"sudo\", \"x\"])\n"
                                  "'\n")
    assert [(site[0], site[2]) for site in sites] == [
        (3, "py-sudo")], sites
    # A quote-led line inside the body ends naive collection early;
    # the cut fragment must refuse loudly, never parse as shell.
    sites, _ = sh_sites_and_edges("c.sh", "python3 -I -c '\n"
                                  "def f(:\n"
                                  "'stray'\n"
                                  "import subprocess\n"
                                  "'\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-py-unparseable")], sites


@canary("sh-python-c-body-not-shell")
def _c_sh_pyc_noshell():
    sites, _ = sh_sites_and_edges("c.sh", "python3 -I -c '\n"
                                  "sudo = 1\n"
                                  "print(sudo)\n"
                                  "'\n")
    assert sites == [], sites


@canary("sh-python-c-opener-tail")
def _c_sh_pyc_tail():
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c 'import subprocess\n"
                                  "subprocess.run([\"sudo\", \"x\"])\n"
                                  "'\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "py-sudo")], sites


@canary("sh-wrapper-c-body")
def _c_sh_wrapperc():
    sites, _ = sh_sites_and_edges("c.sh", "sudo -n sh -c 'sudo -n id'\n")
    assert [site[2] for site in sites] == ["sh-sudo", "sh-sudo"], sites
    sites, _ = sh_sites_and_edges("c.sh", "su nobody -c 'sudo -n id'\n")
    assert [site[2] for site in sites] == ["sh-su", "sh-sudo"], sites
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$X\" sh -c 'sudo -n id'\n")
    assert [site[2] for site in sites] == [
        "sh-dynamic-head", "sh-sudo"], sites


@canary("sh-wrapper-c-negative")
def _c_sh_wrapperc_neg():
    sites, _ = sh_sites_and_edges("c.sh", "sudo ./tool -c file\n"
                                  "echo sh -c 'sudo -n id'\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-wrapper-python-c")
def _c_sh_wrapper_pyc():
    sites, _ = sh_sites_and_edges(
        "c.sh", "sudo -n python3 -c 'import subprocess; "
        "subprocess.run([\"sudo\", \"x\"])'\n")
    assert [site[2] for site in sites] == ["sh-sudo", "py-sudo"], \
        sites


@canary("sh-mask-spliced-dynamic")
def _c_sh_mask_splice():
    # A `$D` splice means the shell rewrites the body before
    # Python sees it: a reviewable dynamic row, never a parse.
    sites, _ = sh_sites_and_edges(
        "c.sh", "x=$(python3 -c 'import subprocess; "
        "subprocess.run(['$D'])' )\n")
    assert [site[2] for site in sites] == ["sh-py-dynamic"], sites


@canary("sh-mask-two-per-line")
def _c_sh_mask_two():
    sites, _ = sh_sites_and_edges(
        "c.sh", "python3 -c 'a = 1'; python3 -c 'import subprocess; "
        "subprocess.run([\"sudo\"])'\n")
    assert [site[2] for site in sites] == ["py-sudo"], sites


@canary("sh-unquote-pairs")
def _c_sh_unquote():
    sites, _ = sh_sites_and_edges("c.sh", "sh -c 'sudo' + 'x'\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    sites, _ = sh_sites_and_edges("c.sh", "sh -c '\\$X args'\n"
                                  "sh -c \"\\$Y args\"\n")
    assert sites == [], sites


@canary("sh-redirect-cut-program")
def _c_sh_redir_cut():
    sites, _ = sh_sites_and_edges(
        "c.sh", "sudo -n true > /dev/null 2>&1\n")
    assert [(site[2], site[3]) for site in sites] == [
        ("sh-sudo", "-n true")], sites
    sites, _ = sh_sites_and_edges("c.sh", "\"$X\" a > o\n")
    assert [(site[2], site[3]) for site in sites] == [
        ("sh-dynamic-head", "\"$X\" a")], sites


@canary("sh-closer-carry")
def _c_sh_carry():
    # The `$(` spans lines, so the closer must carry its depth:
    # without carry the body ends early and `sudo = 1` below
    # leaks into shell scanning as a bogus sudo row.
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c \"\n"
                                  "x = $(echo\n"
                                  "\"done\")\n"
                                  "print(1)\n"
                                  "sudo = 1\n"
                                  "\"\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-py-dynamic")], sites


@canary("sh-opener-closed-first")
def _c_sh_opener_first():
    # A closed first word is single-line even when a later word
    # dangles across lines: the dangling `'b\nsudo x\n'` is one
    # quoted shell word (argv data, never a command), so `sudo x`
    # inside it rows nothing.
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c 'a = 1' + 'b\n"
                                  "sudo x\n"
                                  "'\n")
    assert sites == [], sites


@canary("sh-comment-exact")
def _c_sh_comment():
    assert strip_sh_comment("echo foo#bar") == "echo foo#bar"
    assert strip_sh_comment("FOO=#bar") == "FOO=#bar"
    assert strip_sh_comment("echo foo #bar") == "echo foo "
    assert strip_sh_comment("echo foo;#bar") == "echo foo;"
    assert strip_sh_comment("(echo; #bar") == "(echo; "
    assert strip_sh_comment("echo $#") == "echo $#"
    assert strip_sh_comment("echo ${x#y}") == "echo ${x#y}"
    assert strip_sh_comment("echo \\#notcomment") == \
        "echo \\#notcomment"
    sites, _ = sh_sites_and_edges("c.sh", "# `sudo -n kill` here\n"
                                  "# lead; sudo x\n"
                                  "sudo y # trailing\n")
    assert [(site[2], site[3]) for site in sites] == [
        ("sh-sudo", "y")], sites


@canary("sh-py-dynamic-var")
def _c_sh_pydyn():
    sites, _ = sh_sites_and_edges("c.sh", "python3 -I -c \"$ORACLE\"\n"
                                  "python3 -c \"print($(gen))\"\n"
                                  "python3 -c \"print(`gen`)\"\n")
    assert [site[2] for site in sites] == ["sh-py-dynamic"] * 3, \
        sites
    assert sites[0][3] == "$ORACLE", sites
    # A `$`/backtick inside a single-quoted body is literal text
    # for the shell: parsed as Python (loudly unparseable here).
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c 'print($X)'\n"
                                  "python3 -c 'print(`gen`)'\n")
    assert [site[2] for site in sites] == [
        "sh-py-unparseable"] * 2, sites


@canary("sh-py-dynamic-inline")
def _c_sh_pydyn_inline():
    visitor = PyScope("c.py", "import subprocess\n"
                      "subprocess.run('python3 -c \"$X\"', "
                      "shell=True)\n")
    visitor.visit(visitor.tree)
    constructs = [row["construct"] for row in visitor.sites]
    assert constructs == ["sh-py-dynamic"], constructs


@canary("sh-array-assign")
def _c_sh_array():
    sites, _ = sh_sites_and_edges("c.sh", "GLOBALS=()\n"
                                  "REST=(\"${REST[@]}\" \"$1\")\n"
                                  "A=(\"a)b\" 'c(d' e)\n"
                                  "B=(x (y) z)\n"
                                  "C+=(w)\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "A=(a b); sudo x\n"
                                  "A=(a b) sudo y\n")
    assert [(site[2], site[3]) for site in sites] == [
        ("sh-sudo", "x"), ("sh-sudo", "y")], sites


@canary("sh-quote-pipe")
def _c_sh_quote_pipe():
    # A `|` inside quotes is literal text, never a pipeline
    # (the callers.sh `'$old|$item'` false-positive class); a
    # naive splitter would read `$X` below as a command head.
    sites, _ = sh_sites_and_edges(
        "c.sh", "echo \"malformed pair '$old_file|$item'\" >&2\n"
        "echo \"a|b\" | grep x\n"
        "echo \"a|$X b\" | grep y\n")
    assert sites == [], sites


@canary("sh-dollparen")
def _c_sh_dollparen():
    sites, _ = sh_sites_and_edges(
        "c.sh", "out=$(sudo -n bpftool prog show)\n")
    assert [(site[0], site[2]) for site in sites] == [
        (1, "sh-sudo")], sites
    sites, _ = sh_sites_and_edges(
        "c.sh", "u=$(printf '%s' \"$u\" | tr a b)\n"
        "x=$(echo $(date))\n")
    assert sites == [], sites
    # A `;` inside the span separates there, not outside:
    # exactly one row (splitting outside would double it with
    # a corrupted `b)` program).
    sites, _ = sh_sites_and_edges("c.sh", "x=$(echo a; sudo b)\n")
    assert [(site[0], site[2], site[3]) for site in sites] == [
        (1, "sh-sudo", "b")], sites


@canary("sh-backtick")
def _c_sh_backtick():
    sites, _ = sh_sites_and_edges("c.sh", "x=`sudo foo`\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    # A `;` inside backticks separates there, not outside.
    sites, _ = sh_sites_and_edges("c.sh", "`echo a; sudo b`\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-proc-subst")
def _c_sh_proc():
    sites, _ = sh_sites_and_edges("c.sh", "read x < <(sudo foo)\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    # Process substitution is inert inside double quotes
    # (verified against bash), like any quoted text.
    sites, _ = sh_sites_and_edges("c.sh", "echo \"<(sudo foo)\"\n")
    assert sites == [], sites


@canary("sh-subshell")
def _c_sh_subshell():
    sites, _ = sh_sites_and_edges("c.sh", "(sudo foo)\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-keywords")
def _c_sh_keywords():
    sites, _ = sh_sites_and_edges("c.sh", "if sudo -n true; then\n"
                                  "fi\n"
                                  "while ! sudo x; do\n"
                                  "done\n"
                                  "time -p sudo y\n")
    assert [(site[0], site[2]) for site in sites] == [
        (1, "sh-sudo"), (3, "sh-sudo"), (5, "sh-sudo")], sites
    sites, _ = sh_sites_and_edges("c.sh", "{ sudo foo; }\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    # `case` keeps its subject: no head is stripped there.
    sites, _ = sh_sites_and_edges("c.sh", "case $x in\n"
                                  "a) sudo y;;\n"
                                  "esac\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-sudo")], sites


@canary("sh-eval")
def _c_sh_eval():
    sites, _ = sh_sites_and_edges(
        "c.sh", "eval \"t4_value=\\${$t4_var-}\"\n")
    assert [site[2] for site in sites] == ["sh-eval-dynamic"], \
        sites
    sites, _ = sh_sites_and_edges("c.sh", "eval \"echo hi\"\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "eval \"sudo foo\"\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-unbalanced")
def _c_sh_unbalanced():
    sites, _ = sh_sites_and_edges("c.sh", "echo \"unterminated\n")
    assert [site[2] for site in sites] == ["sh-unbalanced"], \
        sites


@canary("sh-heredoc-subst")
def _c_sh_heredoc_subst():
    sites, _ = sh_sites_and_edges("c.sh", "cat <<EOF\n"
                                  "$(sudo foo)\n"
                                  "EOF\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-sudo")], sites
    # A quoted body is inert: no expansion, no rows.
    sites, _ = sh_sites_and_edges("c.sh", "cat <<'EOF'\n"
                                  "$(sudo foo)\n"
                                  "EOF\n")
    assert sites == [], sites


@canary("sh-heredoc-in-subst")
def _c_sh_heredoc_subst2():
    # A heredoc redirect inside `$(...)` still opens (its body
    # is data, not shell): `$VAR` below rows nothing.
    sites, _ = sh_sites_and_edges("c.sh", "x=$(cat <<EOF\n"
                                  "$VAR\n"
                                  "EOF\n"
                                  ")\n")
    assert sites == [], sites


@canary("sh-heredoc-backslash-delim")
def _c_sh_heredoc_bs():
    sites, _ = sh_sites_and_edges("c.sh", "cat <<\\EOF\n"
                                  "$VAR\n"
                                  "EOF\n")
    assert sites == [], sites


@canary("sh-heredoc-quoted-opener")
def _c_sh_heredoc_quoted():
    # A `<<` inside quotes is text, not a redirect (the
    # knative-e2e.sh `sed` pattern that swallowed 1250 lines):
    # the `sudo` past it still rows.
    sites, _ = sh_sites_and_edges(
        "c.sh", "[ \"$(sed -n \"/<<'SHEOF'\\$/{n;p;q}\" f)\" = x ]\n"
        "sudo y\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-sudo")], sites


@canary("sh-case-pattern-dynamic")
def _c_sh_case_dyn():
    # A `$VAR`-led case pattern line splits as a command head:
    # a fail-closed dynamic row (safe direction), pinned here.
    sites, _ = sh_sites_and_edges("c.sh", "case $x in\n"
                                  "$V|o) cmd;;\n"
                                  "esac\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "sh-dynamic-head")], sites
    # A first segment cut by `)` is a pattern of any shape
    # (quoted words with spaces included), never a command.
    sites, _ = sh_sites_and_edges("c.sh", "case $x in\n"
                                  "\"$ident\" \"$text\") cmd;;\n"
                                  "esac\n")
    assert sites == [], sites


@canary("sh-stitch")
def _c_sh_stitch():
    sites, _ = sh_sites_and_edges("c.sh", "x=$(sudo a\n"
                                  "b)\n")
    assert [(site[0], site[2]) for site in sites] == [
        (1, "sh-sudo")], sites


@canary("sh-depth-cap")
def _c_sh_depth():
    # 60-deep nesting (past the 50 cap) reports instead of
    # crashing; runnable scripts nest far less.
    sites, _ = sh_sites_and_edges("c.sh", "x=" + "$(" * 60 + "y"
                                  + ")" * 60 + "\n")
    assert [site[2] for site in sites] == ["sh-unbalanced"], \
        sites


@canary("sh-comment-joint")
def _c_sh_comment_joint():
    # A `#` line-start inside a multi-line quote is literal
    # text, not a comment: no unbalanced row, and the `sudo`
    # past the string still rows at its own line.
    sites, _ = sh_sites_and_edges("c.sh", "msg=\"a\n"
                                  "# not a comment\n"
                                  "b\"\n"
                                  "sudo x\n")
    assert [(site[0], site[2]) for site in sites] == [
        (4, "sh-sudo")], sites


@canary("sh-arith-literal")
def _c_sh_arith():
    sites, _ = sh_sites_and_edges("c.sh", "echo $((1 | 2))\n"
                                  "echo ${x:-a|b}\n"
                                  "echo $((a) + (b))\n")
    assert sites == [], sites
    # `$((a))` balances exactly: one segment, never split (a
    # stray `)` cut would mislabel the line as a case label).
    segments, _, unbalanced, first_cut = sh_split_top(
        "echo $((a)) | grep x")
    assert not unbalanced, segments
    assert segments == ["echo $((a))", "grep x"], segments
    assert first_cut == "|", first_cut


@canary("sh-py-c-keyword-head")
def _c_sh_py_c_kw():
    # A keyword-headed multi-line `python3 -c` masks like a
    # direct one: one row at the body's own line.
    sites, _ = sh_sites_and_edges(
        "c.sh", "if python3 -c 'import subprocess\n"
        "subprocess.run([\"sudo\"])\n"
        "'; then\n"
        "fi\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "py-sudo")], sites


@canary("sh-unset-in-span")
def _c_sh_unset_span():
    # An `unset` inside a substitution starves the subshell's
    # own children: it rows like a top-level one.
    sites, _ = sh_sites_and_edges(
        "c.sh", "x=$(unset LLVM_PROFILE_FILE; probe)\n")
    assert [site[2] for site in sites] == ["sh-unset-llvm"], \
        sites


@canary("sh-assign-span-words")
def _c_sh_assign_span():
    # An assignment value with spaces fragments across words;
    # the skipped prefix extends past the span close, so span
    # interiors never read as command heads (the callers.sh
    # `tag=$(probe "$ident" "$text")` class).
    sites, _ = sh_sites_and_edges(
        "c.sh", "tag=$(tag_declared_or_used \"$ident\" \"$text\")\n")
    assert sites == [], sites
    sites, _ = sh_sites_and_edges("c.sh", "X=\"a b\" sudo y\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    sites, _ = sh_sites_and_edges("c.sh", "X=$(foo) sudo y\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-array-span")
def _c_sh_array_span():
    # Array parens group words, but spans inside still execute:
    # `$(sudo ...)` elements row like top-level ones.
    sites, _ = sh_sites_and_edges("c.sh", "A=(\"$(sudo foo)\")\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites
    sites, _ = sh_sites_and_edges("c.sh", "A=(a b) sudo y\n")
    assert [site[2] for site in sites] == ["sh-sudo"], sites


@canary("sh-comment-no-stitch")
def _c_sh_comment_stitch():
    # Comment text never stitches: backticks and parens in a
    # `#` line are prose, even unbalanced-looking.
    sites, _ = sh_sites_and_edges("c.sh", "# match their `.name(`\n"
                                  "# calls `x` and `y(` z\n"
                                  "sudo t\n")
    assert [(site[0], site[2]) for site in sites] == [
        (3, "sh-sudo")], sites


@canary("sh-c-multiline")
def _c_sh_c_multi():
    # A multi-line `sh -c` body recurses whole (rows pin the
    # `-c` line): stitching consumed its lines, so nothing
    # else scans them.
    sites, _ = sh_sites_and_edges("c.sh", "sh -c 'sudo a\n"
                                  "sudo b\n"
                                  "'\n")
    assert [(site[0], site[2]) for site in sites] == [
        (1, "sh-sudo"), (1, "sh-sudo")], sites


@canary("sh-c-second-body")
def _c_sh_c_second():
    # Every interpreter-routed `-c` body parses, not just the
    # first (the sealed `sudo sh -c '...' ... setpriv ... sh -c
    # '...'` shape); a `-c` nested inside a body never starts
    # a new one.
    sites, _ = sh_sites_and_edges(
        "c.sh", "\"$X\" sh -c 'true' sh -c 'sudo z'\n")
    assert [site[2] for site in sites] == [
        "sh-dynamic-head", "sh-sudo"], sites
    sites, _ = sh_sites_and_edges("c.sh", "sh -c 'grep -c x'\n")
    assert sites == [], sites


@canary("sh-c-no-double-parse")
def _c_sh_c_nodup():
    # A multi-line `python3 -c` body parses once, newlines
    # intact: exactly one row at the body's own line (a
    # lossy space-joined reparse would add a second row or an
    # unparseable one).
    sites, _ = sh_sites_and_edges("c.sh", "python3 -c 'import subprocess\n"
                                  "subprocess.run([\"sudo\", \"x\"])\n"
                                  "'\n")
    assert [(site[0], site[2]) for site in sites] == [
        (2, "py-sudo")], sites


@canary("sh-big-array")
def _c_sh_big_array():
    # A 300-line array stitches whole: no unbalanced row (the
    # cap covers the ~690-line legitimate array in-tree).
    body = "ABLE=(\n" + "".join(f"# c{i}\nitem{i}\n" for i in range(150))
    sites, _ = sh_sites_and_edges("c.sh", body + ")\n")
    assert sites == [], sites


@canary("sh-heredoc-body-data")
def _c_sh_heredoc_data():
    # In an unquoted body, quotes, parens and `<(...)` are
    # literal data; only `$(...)`/backticks execute, and
    # backslash escapes them.
    sites, _ = sh_sites_and_edges("c.sh", "cat <<EOF\n"
                                  "it's (a test) <(lit)\n"
                                  "\\$(sudo nope)\n"
                                  "$(sudo yep)\n"
                                  "EOF\n")
    assert [(site[0], site[2]) for site in sites] == [
        (4, "sh-sudo")], sites


def self_test():
    """Run every canary; raise on the first miss."""
    failures = []
    for name, func in CANARIES:
        try:
            func()
        except AssertionError as error:
            failures.append(f"{name}: {error}")
    if failures:
        raise SystemExit("scanner self-test failures:\n"
                         + "\n".join(failures))
    return len(CANARIES)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true",
                        help="run the shape canaries and exit")
    parser.add_argument("--verbose", action="store_true",
                        help="prefix site rows with # file:line comments")
    args = parser.parse_args(argv)
    count = self_test()
    if args.self_test:
        print(f"{count} scanner canaries passed")
        return 0
    inventory = collect()
    if args.verbose:
        for row in inventory["sites"]:
            print(f"# {row['file']}:{row['line']}")
            print("\t".join([
                row["file"], row["scope"], str(row["occurrence"]),
                row["construct"], row["program"], row["env"]]))
    else:
        print(json.dumps(inventory))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
