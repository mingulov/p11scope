#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical driver-environment inventory for the coverage closure.

Scans every Python/shell source under the workspace root (except build
outputs, vendored inputs and version control) for subprocess spawns
that replace the environment, plus every shell privilege/context
wrapper, and derives the script-execution graph (Rust tests -> scripts,
scripts -> scripts). The `coverage_driver_closure` Rust test pins the
emitted site inventory byte for byte and re-derives reachability, so a
new, moved or edited site fails until a human dispositions it.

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
Site constructs (shell, line-based): sh-env-i, sh-sudo (including
`$VAR` uses where `VAR` holds a sudo argv), sh-su, sh-runuser,
sh-chroot, sh-setpriv, constant `sh -c` bodies (scanned recursively).
`unset`/`env -u`/unexport forms are silent unless they name
`LLVM_PROFILE_FILE`, which fails flat (see `llvm_scrubs`). A leading
`LLVM_PROFILE_FILE=x` assignment prefix is an override row
(`sh-env-llvm`), like `env LLVM_PROFILE_FILE=x`.
Rust-secreted scripts: rs-shebang rows pin every `#!/bin/sh` (or env)
string in Rust sources (generated fixture scripts).

Edges: Rust execution windows (`run_ok`, `run_native_python_suite`,
`run_group`, `Command::new` chains, plus `let`/`const` indirection
for suite paths) to script literals; Python constant program paths
(`subprocess` first arguments, instance `sh`/`python3` wrappers) to
scripts; shell `sh`/`bash`/`.`/`source`/`python3` constants to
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
`llvm_scrubs` (`LLVM_PROFILE_FILE` unsets, flat failure) and
`preexec_clashes` (files pairing `preexec_fn=` with an environment
clear, flat failure). `--self-test` runs the shape canaries below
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
    """Yield (relative path, absolute path) for .py/.sh/.rs sources."""
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".")
            and d != "__pycache__"
        )
        for name in sorted(filenames):
            if is_source_name(name):
                full = Path(dirpath) / name
                yield str(full.relative_to(ROOT)), full


def is_source_name(name):
    """Scanned suffixes (shell templates are shell)."""
    return name.endswith((".py", ".sh", ".sh.in", ".rs"))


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

    def scope(self):
        return ".".join(self.stack) if self.stack else "<module>"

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

    def _argv_wrapper_row(self, node, argv):
        """Rows for wrapper-headed argv (`sudo`, runners, `env`)."""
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
                         self.env_use(self.kwarg(node, "env")))
            return

    def _emit_sh_text(self, node, text, func):
        """Classify shell text through the shell classifier."""
        body_vars = {}
        for raw in text.splitlines():
            sh_sudo_assign(strip_sh_comment(raw), body_vars)
        rows = []
        file_edges = []
        for raw in text.splitlines():
            stripped = strip_sh_comment(raw)
            sh_llvm_stripped_checks(stripped, node.lineno, func, rows)
            for segment in sh_command_words(stripped):
                sh_classify_segment(node.lineno, func, segment,
                                    body_vars, rows, file_edges)
        for _, _, construct, program, env in rows:
            self.add(node, construct, program, env, scope=func)
        for target in file_edges:
            self.edges.append(("path", target))

    def _sh_c_body(self, node, arg):
        """An `sh -c` body is shell code: classify it as such.

        Same machinery as shell sources (sudo/env/scrub rows, script
        edges, LLVM-stripping checks), scoped `:sh-c`; body-local
        $SUDO vars only (inherited shell vars don't cross `sh -c`).
        """
        text = self.resolve_body_text(arg)
        if text is None:
            self.add(node, "run-dynamic", self.seg(arg),
                     self.env_use(self.kwarg(node, "env")))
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
            positions = []
            if argv:
                self._argv_wrapper_row(node, argv)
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
                                    self.env_use(self.kwarg(node, "env")))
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
                                     self.env_use(self.kwarg(node, "env")))
                            break
                        if saw_m:
                            module = self.resolve_body_text(arg)
                            if module is not None and re.fullmatch(
                                    r"[A-Za-z_][A-Za-z0-9_.]*", module):
                                self.imports.append((module, node.lineno))
                            else:
                                self.add(node, "run-dynamic", self.seg(arg),
                                         self.env_use(self.kwarg(node, "env")))
                            break
                        if shell_c:
                            # A `-c` body is code, not a program
                            # position: classify it, don't edge it.
                            self._sh_c_body(node, arg)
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
                                 self.env_use(self.kwarg(node, "env")))
                    continue
                consts = [const for const in self.const_strs(arg)
                          if const.endswith((".py", ".sh"))]
                if consts:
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
                            continue
                        self.edges.append(("const", const))
                elif not isinstance(arg, ast.Constant):
                    # A computed program (call, subscript, f-string):
                    # unresolvable statically; the row pins the call
                    # and the note names the reviewed value set.
                    self.add(node, "run-dynamic", self.seg(arg),
                             self.env_use(self.kwarg(node, "env")))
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
    """Cut an unquoted `#` comment (single/double quote aware)."""
    out = []
    quote = None
    idx = 0
    while idx < len(line):
        char = line[idx]
        if quote is None:
            if char in ("'", '"'):
                quote = char
            elif char == "#":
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


def sh_command_words(text):
    """Split a command line into segments at shell separators."""
    segments = re.split(r"[;|&()<>]+", text)
    return [seg.strip() for seg in segments if seg.strip()]


RUNNER_PREFIXES = {"timeout", "setsid", "unshare", "strace", "flock",
                   "nice", "ionice", "taskset", "numactl", "chrt", "stdbuf",
                   "script", "watch"}
XARGS_VALUE_OPTS = {"-n", "-P", "-s", "-E", "-I", "-a", "-d", "--max-args",
                    "--max-procs", "--max-chars", "--eof", "--replace",
                    "--arg-file", "--delimiter"}


def sh_var_name(word):
    """`$VAR`/`${VAR...}` to `VAR`, else None."""
    if not word.startswith("$"):
        return None
    inner = word[1:].strip("{}")
    return re.split(r"[:\-+=?]", inner, maxsplit=1)[0] or None


def sh_effective_command(words, sudo_vars):
    """(head, rest) with VAR= prefixes and runner chains resolved.

    Skips leading assignments, then one preserving-runner chain
    (`timeout 5 sudo ...`, `xargs -0 sudo ...`, `find ... -exec sudo
    {} ;`), so a wrapper behind a runner still counts. Returns the
    raw head when no wrapper follows a runner.
    """
    idx = 0
    while idx < len(words) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                        words[idx]):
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
                    or os.path.basename(word) == "env":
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
                or os.path.basename(rest[pos]) == "env"):
            return rest[pos], rest[pos + 1:]
        return head, rest
    if base == "find":
        for pos, word in enumerate(rest):
            if word in ("-exec", "-execdir", "-ok") and pos + 1 < len(rest):
                target = rest[pos + 1]
                if os.path.basename(target) in SH_WRAPPERS \
                        or os.path.basename(target) == "env":
                    return target, rest[pos + 2:]
        return head, rest
    return head, rest


def sh_classify_segment(number, func, segment, sudo_vars, sites, edges):
    """Classify one shell command segment into sites/edges."""
    words = SH_WORD_SPLIT.split(segment)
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
    head, rest = sh_effective_command(words, sudo_vars)
    if head is None:
        return
    base = os.path.basename(head)
    var = sh_var_name(head)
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
    if base in ("sh", "bash", "/bin/sh", "/bin/bash"):
        for arg in rest:
            if arg in ("-c", "-lc") or arg.startswith("-"):
                continue
            target = arg.strip("\"'")
            if target.endswith((".sh", ".py")):
                edges.append(target)
            break
        # Constant -c bodies are shell code: scan recursively (the body
        # is one shell word, so rejoin what whitespace-splitting cut).
        for pos, arg in enumerate(rest):
            if arg in ("-c", "-lc") and pos + 1 < len(rest):
                body = " ".join(rest[pos + 1:]).strip().strip("\"'")
                if "\n" not in body:
                    for sub in sh_command_words(body):
                        sh_classify_segment(number, func, sub, sudo_vars,
                                            sites, [])
    if base in (".", "source", "python3", "/usr/bin/python3"):
        for arg in rest:
            if arg.startswith("-"):
                continue
            target = arg.strip("\"'")
            if target.endswith((".sh", ".py")):
                edges.append(target)
            break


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
    for start, end, _, _ in bodies:
        body_lines.update(range(start + 1, end + 1))
    for number, raw in joined_all:
        if number in body_lines:
            # Heredoc data, not shell: scanned per consumer below.
            continue
        stripped = strip_sh_comment(raw)
        header = SH_FUNC_RE.match(stripped)
        if header:
            func = header.group(1)
        sh_sudo_assign(stripped, sudo_vars)
        for variant in (stripped, raw):
            # A `pattern)` case label is not a command: skip the first
            # segment of a label-shaped line.
            label = re.match(r"^\s*[A-Za-z0-9_*?|\[\]\"'%-]+\s*\)",
                             variant) is not None
            for pos, segment in enumerate(sh_command_words(variant)):
                if pos == 0 and label:
                    continue
                file_edges = []
                sh_classify_segment(number, func, segment, sudo_vars,
                                    sites, file_edges)
                edges.extend((rel, target) for target in file_edges)
        sh_llvm_stripped_checks(stripped, number, func, sites)
    # Heredoc bodies by consumer (function scope at the redirect line).
    for start, end, consumer, body in bodies:
        if consumer == "data":
            continue
        body_func = "<top>"
        for number, raw in joined_all:
            if number >= start:
                break
            header = SH_FUNC_RE.match(strip_sh_comment(raw))
            if header:
                body_func = header.group(1)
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
            for offset, line in enumerate(body.split("\n"),
                                          start=start + 1):
                for segment in sh_command_words(strip_sh_comment(line)):
                    file_edges = []
                    sh_classify_segment(offset, body_func, segment,
                                        sudo_vars, sites, file_edges)
                    edges.extend((rel, target) for target in file_edges)
    # Deduplicate (stripped/raw variants double-report).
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
        # A `-c` body is shell code: scan for edges, not prose.
        if re.search(r"(^|\s)-(c|lc)\s", " " + value) or value.lstrip(
                ).startswith(("sh -c", "bash -c")):
            for sub in sh_command_words(value):
                words = SH_WORD_SPLIT.split(sub)
                head, rest = sh_effective_command(words, {})
                if head is None:
                    continue
                if os.path.basename(head) in (
                        "sh", "bash", ".", "source", "python3",
                        "/bin/sh", "/bin/bash", "/usr/bin/python3"):
                    for arg in rest:
                        if arg in ("-c", "-lc") or arg.startswith("-"):
                            continue
                        target = resolve(arg.strip("\"'"))
                        if target is not None and not target.startswith(
                                "AMBIGUOUS:"):
                            edges.append((rel, target))
                        break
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


def sh_heredoc_bodies(joined):
    """(start, end, consumer, text) heredoc bodies over joined lines.

    `joined` is join_continuations output; start/end are 1-based file
    lines (redirect .. delimiter, both inclusive) and text the body.
    Consumer is `python` when the redirect runs `python3 -`, `shell`
    when it runs `sh`/`bash` without a script target, else `data`
    (written files, patterns: skipped).
    """
    bodies = []
    idx = 0
    while idx < len(joined):
        start, text = joined[idx]
        stripped = strip_sh_comment(text)
        redirect = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)",
                             stripped)
        if not redirect:
            idx += 1
            continue
        delimiter = redirect.group(1)
        consumer = "data"
        for segment in sh_command_words(stripped):
            words = SH_WORD_SPLIT.split(segment)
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
        bodies.append((start, end_line, consumer, body))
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
    for rel, full in iter_sources():
        if rel.endswith(".py"):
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
        elif rel.endswith((".sh", ".sh.in")):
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
        elif rel.endswith(".rs"):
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
