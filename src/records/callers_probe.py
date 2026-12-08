# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Compiler-driven caller inventory for the records lane.

Renames every mirrored item to a probe name, lets rustc report the
breakage, and attributes each error to its caller. Rust source
structure (declarations, impls, uses, modules, patterns, cfg
regions, macro spans) comes from real `syn` parses
(`src/records/parse_facts.rs`, consumed as JSON facts); the probe
never scans Rust syntax as text. Anything the parser cannot
classify is a typed refusal, never a silent drop.

Row format (one per line, byte-exact against `callers.tsv`):
`path:line:U:item` for compiler-resolved callers,
`path:line:R:item:reason` for typed refusals.
"""

import argparse
import bisect
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time


def _elapsed(start):
    """Whole seconds since `start` (stderr phase/check timing)."""
    return f"{time.monotonic() - start:.0f}s"


class Refusal(Exception):
    """Typed refusal: reason + detail, exit code 2."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


IDENT = r"[A-Za-z_][A-Za-z0-9_]*"


def probe_name(ident, index):
    return f"{ident}__probe{index}XQ"


# ---------------------------------------------------------------------------
# Use-statement parsing (verbatim from the retired resolver).
# ---------------------------------------------------------------------------


def line_starts(data):
    """Byte offsets where each line starts (bytes or str)."""
    newline = b"\n" if isinstance(data, bytes) else "\n"
    starts, i = [0], 0
    while True:
        i = data.find(newline, i)
        if i < 0:
            return starts
        starts.append(i + 1)
        i += 1


def line_of(offsets, pos):
    """1-based line number for offset pos given line-start offsets."""
    return bisect.bisect_right(offsets, pos)


def parse_mirrors(path):
    """[(old_file, item)] for `live = true` rows, in file order."""
    rows = []
    old_file, item, live = None, None, False
    with open(path) as handle:
        for line in handle:
            stripped = line.strip()
            if stripped == "[[mirrors]]":
                if old_file is not None and live:
                    rows.append((old_file, item))
                old_file, item, live = None, None, False
                continue
            match = re.match(r'old_file = "(.*)"', stripped)
            if match:
                old_file = match.group(1)
            match = re.match(r'item = "(.*)"', stripped)
            if match:
                item = match.group(1)
            if stripped == "live = true":
                live = True
    if old_file is not None and live:
        rows.append((old_file, item))
    if not rows:
        raise Refusal("probe-no-mirrors", f"{path} has no live rows")
    return rows


def parse_markers(path):
    """{(file, item): line} from CALLERS.md PORTED rows."""
    markers = {}
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) != 3 or not cells[1:]:
                continue
            if not re.match(r"^PORTED\b", cells[2]):
                continue
            found = re.findall(r"`([^`]+\.rs):(\d+)`", cells[0])
            names_cell = re.sub(r"`[^`]+\.rs:\d+`", "", cells[0])
            names = []
            for span in re.findall(r"`([^`]*)`", names_cell):
                names.extend(piece.strip() for piece in span.split(","))
            if len(found) == 1 and len(names) == 1:
                markers[(found[0][0], names[0])] = int(found[0][1])
    if not markers:
        raise Refusal("probe-no-markers", f"{path} has no PORTED rows")
    return markers


def splice_span(lines, starts, offset, old, new, where):
    """Splice [offset, offset+len(old)) after verifying it reads old.

    Byte lines with byte offsets (syn offsets are bytes; `str`
    indexing would corrupt multibyte files).
    """
    old_bytes = old.encode("utf-8") if isinstance(old, str) else old
    new_bytes = new.encode("utf-8") if isinstance(new, str) else new
    number = line_of(starts, offset)
    line_off = starts[number - 1]
    column = offset - line_off
    line_text = lines[number - 1]
    if line_text[column : column + len(old_bytes)] != old_bytes:
        raise Refusal("probe-splice-mismatch", f"{where}:{number} want {old!r}")
    lines[number - 1] = (
        line_text[:column] + new_bytes + line_text[column + len(old_bytes) :]
    )
    return number


def atomic_write_lines(path, lines):
    """Write byte lines via temp + rename (breaks hardlinks safely).

    Probe trees hardlink the pristine tree for speed; an in-place
    write would corrupt the shared inode (the real worktree).
    Bytes throughout: text mode would translate newlines and
    corrupt non-ASCII offsets on multibyte files.
    """
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".probe-write-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.writelines(lines)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def link_or_copy(source, target):
    """Hardlink when possible, copying across devices."""
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


def make_probe_tree(root, work, tag):
    """Hardlink copy of the working tree minus .git and target/."""
    probe = os.path.join(work, f"probe-{tag}")
    shutil.rmtree(probe, ignore_errors=True)
    os.makedirs(probe)
    for entry in sorted(os.listdir(root)):
        if entry in (".git", "target"):
            continue
        source = os.path.join(root, entry)
        target = os.path.join(probe, entry)
        if os.path.isdir(source) and not os.path.islink(source):
            shutil.copytree(source, target, copy_function=link_or_copy)
        else:
            link_or_copy(source, target)
    return probe


def tracked_rs_files(root):
    """Newline-exact tracked Rust paths (never whitespace-split)."""
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "*.rs"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if out.returncode != 0:
        raise Refusal("probe-not-a-repo", f"git ls-files failed in {root}")
    return sorted(
        path
        for path in out.stdout.decode("utf-8", "surrogateescape").split("\0")
        if path.endswith(".rs")
    )


def walk_rs_files(root):
    """All `.rs` files under root, relative and sorted (fixtures)."""
    files = []
    for directory, _, names in os.walk(root):
        for name in sorted(names):
            if name.endswith(".rs"):
                files.append(
                    os.path.relpath(os.path.join(directory, name), root)
                )
    return sorted(files)


def cargo_prefix(p11_lock):
    """Command prefix: p11-lock wrapped when present, else direct."""
    base = ["mise", "exec", "--", "./scripts/cargo.sh", "+1.99.1"]
    if p11_lock and os.path.isfile(p11_lock) and os.access(p11_lock, os.X_OK):
        return [p11_lock] + base
    return base


def cargo_metadata(root, cargo):
    """Parsed `cargo metadata --no-deps` for the host workspace.

    Waits as long as the build queue needs (no timeout): waiting
    is expected and is not a failure.
    """
    try:
        proc = subprocess.run(
            cargo + ["metadata", "--format-version", "1", "--no-deps"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
            timeout=None,
        )
    except subprocess.TimeoutExpired:
        raise Refusal("probe-metadata-timeout", root)
    if proc.returncode != 0:
        raise Refusal("probe-metadata-failed", f"exit {proc.returncode}")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise Refusal("probe-metadata-unparseable", root)


def workspace_roots(metadata, root):
    """[(crate_name, kind, rel_path)] for every compiled target."""
    roots = []
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            kinds = set(target.get("kind", []))
            if not kinds & {"lib", "bin", "test", "example", "bench"}:
                continue
            src = target["src_path"]
            rel = os.path.relpath(src, root)
            roots.append((target["name"], sorted(kinds)[0], rel))
    if not roots:
        raise Refusal("probe-no-targets", root)
    return sorted(set(roots))


def package_deps(metadata):
    """{package_name: {dep_name}} for host-workspace packages."""
    deps = {}
    for package in metadata.get("packages", []):
        deps[package["name"]] = {
            dep["name"] for dep in package.get("dependencies", [])
        }
    return deps


def target_dep_edges(metadata):
    """{target_name: {lib_target_names}} it can `use` by crate name."""
    pkg_of_target = {}
    lib_of_pkg = {}
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            pkg_of_target[target["name"]] = package["name"]
            if "lib" in target.get("kind", []):
                lib_of_pkg[package["name"]] = target["name"]
    pkg_deps = package_deps(metadata)
    edges = {}
    for target, pkg in pkg_of_target.items():
        edges[target] = {
            lib_of_pkg[dep]
            for dep in pkg_deps.get(pkg, set())
            if dep in lib_of_pkg
        }
        # Bins, examples, tests and benches link their own lib.
        if pkg in lib_of_pkg:
            edges[target].add(lib_of_pkg[pkg])
    return edges


# ---------------------------------------------------------------------------
# Cfg evaluation: host target, features, build-script decisions
# ---------------------------------------------------------------------------

ARCH_WIDTH = {
    "x86_64": "64",
    "aarch64": "64",
    "x86": "32",
    "arm": "32",
    "aarch32": "32",
    "riscv64": "64",
    "riscv32": "32",
    "powerpc64": "64",
    "s390x": "64",
    "mips64": "64",
    "sparc64": "64",
}


def rustc_host_target():
    """(arch, os, env) from `rustc -vV` (host property)."""
    try:
        proc = subprocess.run(
            ["mise", "exec", "--", "rustc", "-vV"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Refusal("probe-no-rustc", "rustc -vV failed")
    host = None
    for line in proc.stdout.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
    if not host:
        raise Refusal("probe-no-target", "no host line in rustc -vV")
    parts = host.split("-")
    if len(parts) < 3:
        raise Refusal("probe-no-target", f"unparseable host {host}")
    arch, os_name, env = parts[0], parts[2], parts[3] if len(parts) > 3 else ""
    if arch == "bpfeb":
        arch = "bpf"
    elif arch == "bpfel":
        arch = "bpf"
    return arch, os_name, env


def build_script_cfgs(work, package):
    """Custom cfgs the package's build script(s) actually set.

    Parsed from the build output files in the shared inventory
    target dir: ground truth of what the compiler saw.
    """
    found = set()
    prefix = package + "-"
    target_dir = os.path.join(work, "target")
    for build_dir, _, files in os.walk(target_dir):
        if os.path.basename(os.path.dirname(build_dir)) != "build":
            continue
        if not os.path.basename(build_dir).startswith(prefix):
            continue
        if "output" not in files:
            continue
        try:
            with open(os.path.join(build_dir, "output")) as handle:
                text = handle.read()
        except OSError:
            continue
        for match in re.finditer(r"cargo:rustc-cfg=([A-Za-z_][A-Za-z0-9_]*)", text):
            found.add(match.group(1))
        for match in re.finditer(
            r"cargo:rustc-cfg=([A-Za-z_][A-Za-z0-9_]*)=\"([^\"]*)\"", text
        ):
            found.add(f"{match.group(1)}={match.group(2)}")
    return found


def rustflags_cfgs(env=None):
    """Custom --cfg flags from RUSTFLAGS (repo env + process env)."""
    import shlex

    if env is None:
        env = os.environ
    found = set()
    try:
        tokens = shlex.split(env.get("RUSTFLAGS", ""))
    except ValueError:
        raise Refusal("probe-bad-rustflags", "RUSTFLAGS does not parse")
    index = 0
    while index < len(tokens):
        token = tokens[index]
        name = None
        if token == "--cfg" and index + 1 < len(tokens):
            name = tokens[index + 1]
            index += 1
        elif token.startswith("--cfg"):
            rest = token[len("--cfg"):]
            if rest.startswith("="):
                name = rest[1:]
        index += 1
        if name:
            match = re.match(
                r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*\"([^\"]*)\")?$",
                name.strip(),
            )
            if match:
                if match.group(2) is None:
                    found.add(match.group(1))
                else:
                    found.add(f"{match.group(1)}={match.group(2)}")
    return found


def package_prefixes(metadata, root):
    """[(package, rel_dir)] for host-workspace packages."""
    prefixes = []
    for package in metadata.get("packages", []):
        manifest = package.get("manifest_path", "")
        try:
            rel = os.path.relpath(os.path.dirname(manifest), root)
        except ValueError:
            continue
        prefixes.append((package["name"], "" if rel == "." else rel))
    prefixes.sort(key=lambda entry: -len(entry[1]))
    return prefixes


def package_of(path, prefixes):
    """Package owning a repo-relative path (longest prefix wins)."""
    for package, prefix in prefixes:
        if not prefix or path == prefix or path.startswith(prefix + os.sep):
            return package
    return None


# ---------------------------------------------------------------------------
# Parse facts (syn JSON from records::parse_facts)
# ---------------------------------------------------------------------------

FACTS_SCHEMA = "p11scope-parse-facts/1"

DUMP_TEST = "records::parse_facts::dump_tree_facts"


def dump_facts(root, files, mirrors, cargo, work):
    """Facts JSON for a tree via the dump test (framed stdout).

    The dump often runs on a build host whose files stay remote,
    so the bytes travel back through the pipe, never the
    filesystem. Refuses loudly when the frame is missing.
    """
    bare = sorted(item for _, item in mirrors if "::" not in item)
    methods = sorted(
        f"{item.rsplit('::', 1)[-1]}={item}"
        for _, item in mirrors
        if "::" in item
    )
    list_path = os.path.join(work, "facts-files.nul")
    with open(list_path, "wb") as handle:
        for path in files:
            handle.write(path.encode("utf-8") + b"\0")
    env = dict(os.environ)
    env["P11_FACTS_ROOT"] = root
    env["P11_FACTS_FILES"] = list_path
    env["P11_FACTS_BARE"] = ",".join(bare)
    env["P11_FACTS_METHODS"] = ",".join(methods)
    dump_start = time.monotonic()
    print("probe: facts dump start", file=sys.stderr, flush=True)
    out = subprocess.run(
        cargo
        + [
            "test", "--locked", "-p", "p11scope", "--lib",
            "-q", DUMP_TEST, "--", "--exact", "--nocapture",
        ],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        env=env,
    )
    print(
        f"probe: facts dump done in {_elapsed(dump_start)}",
        file=sys.stderr,
    )
    if out.returncode != 0:
        raise Refusal("probe-facts-dump-failed", out.stderr.strip()[-400:])
    frames = []
    inside = None
    for line in out.stdout.splitlines():
        if line == "P11_FACTS_BEGIN":
            inside = []
        elif line == "P11_FACTS_END":
            if inside is None:
                raise Refusal("probe-facts-dump-failed", "stray frame end")
            frames.append("\n".join(inside))
            inside = None
        elif inside is not None:
            inside.append(line)
    if len(frames) != 1:
        raise Refusal(
            "probe-facts-dump-failed", f"want 1 frame, got {len(frames)}"
        )
    try:
        return json.loads(frames[0])
    except json.JSONDecodeError as error:
        raise Refusal("probe-facts-parse", str(error))


def load_facts(payload, files, mirrors):
    """Validated {path: facts}; refuses schema/input drift."""
    if not isinstance(payload, dict) or payload.get("schema") != FACTS_SCHEMA:
        raise Refusal("probe-facts-schema", str(payload.get("schema"))[:60])
    want_bare = sorted(item for _, item in mirrors if "::" not in item)
    want_methods = sorted(
        [
            {"ident": item.rsplit("::", 1)[-1], "item": item}
            for _, item in mirrors
            if "::" in item
        ],
        key=lambda row: row["ident"],
    )
    if payload.get("mirrored_bare") != want_bare:
        raise Refusal("probe-facts-mirrors", "bare set drifted")
    got_methods = sorted(
        payload.get("mirrored_methods", []), key=lambda row: row["ident"]
    )
    if got_methods != want_methods:
        raise Refusal("probe-facts-mirrors", "method set drifted")
    got = payload.get("files", {})
    missing = [path for path in files if path not in got]
    if missing:
        raise Refusal("probe-facts-incomplete", missing[0][:100])
    extra = [path for path in got if path not in set(files)]
    if extra:
        raise Refusal("probe-facts-unexpected", extra[0][:100])
    for path in files:
        entry = got[path]
        if entry.get("read_error"):
            raise Refusal(
                "probe-facts-read-error",
                f"{path}: {entry.get('parse_error', '')[:100]}",
            )
    return got


# Reasons that always refuse (meaningful shapes, never silent).
UNCLASSIFIED_REFUSALS = {
    "concat-idents-call": "probe-concat-idents",
    "doc-include-unresolved": "probe-doc-include",
    "raw-attr-name": "probe-raw-attr",
    "attr-payload-unreadable": "probe-attr-payload-unreadable",
    "region-unverifiable": "probe-region-unverifiable",
    "verbatim-item": "probe-verbatim-item",
    "attr-unprocessed": "probe-attr-unprocessed",
    "attr-double-processed": "probe-attr-double-processed",
    "matches-attr-present": "probe-matches-attr",
}


def check_unclassified(facts, strict=True):
    """Refuse on unclassifiable sites (audit reasons stay data)."""
    for path in sorted(facts):
        for row in facts[path].get("unclassified", []):
            reason = row.get("reason", "")
            code = UNCLASSIFIED_REFUSALS.get(reason)
            if code is None:
                continue
            if reason == "concat-idents-call" and not strict:
                continue
            raise Refusal(
                code, f"{path}:{row.get('line')}: {row.get('detail', '')[:100]}"
            )


def check_cfg_audits(facts):
    """Every cfg/path attr seen must attach (or refuse loudly)."""
    for path in sorted(facts):
        entry = facts[path]
        regions = entry.get("cfg_regions", [])
        seen = entry.get("cfg_seen", [])
        for row in seen:
            if row.get("form") != "cfg":
                continue
            if not any(
                region.get("predicate") == row.get("predicate")
                and region.get("start_line") == row.get("line")
                for region in regions
            ):
                raise Refusal(
                    "probe-cfg-unattached",
                    f"{path}:{row.get('line')}: {row.get('predicate', '')[:60]}",
                )
        attrs = entry.get("cfg_attrs", [])
        for row in seen:
            if row.get("form") != "cfg_attr":
                continue
            if not any(
                attr.get("predicate") == row.get("predicate")
                and attr.get("line") == row.get("line")
                for attr in attrs
            ):
                raise Refusal(
                    "probe-cfg-attr-unattached", f"{path}:{row.get('line')}"
                )
        for row in attrs:
            inner = (row.get("inner") or "").strip()
            head = re.split(r"\s*\(", inner, maxsplit=1)[0]
            if head in ("path", "cfg"):
                raise Refusal(
                    "probe-cfg-attr-path",
                    f"{path}:{row.get('line')}: {inner[:60]}",
                )
            if not inner:
                raise Refusal(
                    "probe-cfg-attr-unreadable", f"{path}:{row.get('line')}"
                )
        mods = sorted(mod.get("line", 0) for mod in entry.get("mods", []))
        for row in entry.get("path_attrs", []):
            below = [line for line in mods if line > row.get("line", 0)]
            if not below:
                raise Refusal(
                    "probe-path-orphan",
                    f"{path}:{row.get('line')}: {row.get('value', '')[:60]}",
                )


def text_sha(data):
    """First 16 hex chars of a source sha256 (matches the dump)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()[:16]


def read_root_text(root, facts, path):
    """Root file bytes, verified against the facts skew guard."""
    full = os.path.join(root, path)
    with open(full, "rb") as handle:
        data = handle.read()
    if text_sha(data) != facts[path].get("text_sha"):
        raise Refusal("probe-facts-skew", f"{path} changed mid-run")
    return data


# ---------------------------------------------------------------------------
# cfg predicates: real grammar, dual test polarity
# ---------------------------------------------------------------------------


def tokenize_cfg(text):
    """[(kind, value)] for a cfg predicate (strict, loud)."""
    tokens = []
    pos = 0
    while pos < len(text):
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char in "(),=":
            tokens.append((char, char))
            pos += 1
        elif char == '"':
            out = ["\""]
            pos += 1
            while pos < len(text):
                if text[pos] == "\\" and pos + 1 < len(text):
                    out.append(text[pos : pos + 2])
                    pos += 2
                elif text[pos] == '"':
                    out.append('"')
                    pos += 1
                    break
                else:
                    out.append(text[pos])
                    pos += 1
            else:
                raise Refusal("probe-bad-cfg", text[:80])
            tokens.append(("str", "".join(out)))
        elif char.isalpha() or char == "_":
            end = pos + 1
            while end < len(text) and (
                text[end].isalnum() or text[end] == "_"
            ):
                end += 1
            tokens.append(("ident", text[pos:end]))
            pos = end
        else:
            raise Refusal("probe-bad-cfg", text[:80])
    return tokens


def unescape_cfg_str(quoted):
    """Value of a "..." cfg literal (standard escapes)."""
    body = quoted[1:-1]
    out = []
    pos = 0
    while pos < len(body):
        if body[pos] != "\\":
            out.append(body[pos])
            pos += 1
            continue
        nxt = body[pos + 1 : pos + 2]
        simple = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "0": "\0", "'": "'"}
        if nxt in simple:
            out.append(simple[nxt])
            pos += 2
        elif nxt == "x" and re.match(r"[0-9a-fA-F]{2}", body[pos + 2 : pos + 4]):
            out.append(chr(int(body[pos + 2 : pos + 4], 16)))
            pos += 4
        elif nxt == "u" and body[pos + 2 : pos + 3] == "{":
            end = body.find("}", pos + 3)
            digits = body[pos + 3 : end] if end >= 0 else ""
            if not digits or not re.match(r"[0-9a-fA-F]{1,6}$", digits):
                raise Refusal("probe-bad-cfg", quoted[:80])
            out.append(chr(int(digits, 16)))
            pos = end + 1
        else:
            raise Refusal("probe-bad-cfg", quoted[:80])
    return "".join(out)


def parse_cfg_predicate(text):
    """Nested (combinator, [parts]) / (atom, key, value) form."""
    tokens = tokenize_cfg(text)
    node, pos = _parse_cfg_predicate(tokens, 0, text)
    if pos != len(tokens):
        raise Refusal("probe-bad-cfg", text[:80])
    return node


def _parse_cfg_predicate(tokens, pos, text):
    if pos >= len(tokens) or tokens[pos][0] != "ident":
        raise Refusal("probe-bad-cfg", text[:80])
    name = tokens[pos][1]
    pos += 1
    if name in ("all", "any", "not"):
        if pos >= len(tokens) or tokens[pos][0] != "(":
            raise Refusal("probe-bad-cfg", text[:80])
        pos += 1
        parts = []
        if pos < len(tokens) and tokens[pos][0] == ")":
            pos += 1
        else:
            while True:
                part, pos = _parse_cfg_predicate(tokens, pos, text)
                parts.append(part)
                if pos < len(tokens) and tokens[pos][0] == ",":
                    pos += 1
                    continue
                if pos < len(tokens) and tokens[pos][0] == ")":
                    pos += 1
                    break
                raise Refusal("probe-bad-cfg", text[:80])
        if name == "not" and len(parts) != 1:
            raise Refusal("probe-bad-cfg", text[:80])
        return (name, parts), pos
    if pos < len(tokens) and tokens[pos][0] == "=":
        if pos + 1 >= len(tokens) or tokens[pos + 1][0] != "str":
            raise Refusal("probe-bad-cfg", text[:80])
        value = unescape_cfg_str(tokens[pos + 1][1])
        return ("atom", name, value), pos + 2
    return ("atom", name, None), pos


class CfgAtoms:
    """Evaluates cfg predicates per checked config and package.

    configs is [{package: {features}}], one entry per checked
    cargo config. `test` is tri-state per target: every predicate
    is evaluated under both test=True (test targets) and
    test=False (the lib target), since `--all-targets` builds
    both. A predicate is off only when false under EVERY
    (config, test) pair; on when true under ANY; otherwise
    unknown (refuses when a mirrored ident is mentioned). Target
    atoms follow the check host, custom atoms follow the
    build-script outputs + RUSTFLAGS. Features are per-package: a
    feature name set only exists where its package defines it.
    """

    def __init__(self, arch, os_name, env, configs, customs):
        self.arch = arch
        self.os_name = os_name
        self.env = env
        self.width = ARCH_WIDTH.get(arch)
        if self.width is None:
            raise Refusal("probe-unknown-arch", arch)
        if not configs:
            raise Refusal("probe-no-configs", "empty config list")
        self.configs = configs
        self.customs = set(customs)
        self.parsed = {}

    def atom_in(self, key, value, features, test):
        if key == "test":
            return test
        if key == "debug_assertions":
            return True
        if key == "unix":
            return self.os_name in ("linux", "macos", "ios", "freebsd")
        if key == "windows":
            return self.os_name == "windows"
        if value is None:
            if key in self.customs:
                return True
            if key in ("docsrs", "miri", "coverage", "cargo-clippy"):
                return None
            # A bare custom cfg never set by build scripts or
            # flags is off in every checked config.
            return False
        if key == "feature":
            return value in features
        if key == "target_arch":
            return value == self.arch
        if key == "target_os":
            return value == self.os_name
        if key == "target_env":
            return value == self.env
        if key == "target_family":
            families = {
                "linux": "unix",
                "macos": "unix",
                "ios": "unix",
                "windows": "windows",
            }
            return families.get(self.os_name) == value
        if key == "target_pointer_width":
            return value == self.width
        if key == "target_endian":
            big = {"s390x", "sparc64", "mips64", "powerpc64"}
            return (self.arch in big) == (value == "big")
        pair = f"{key}={value}"
        if pair in self.customs:
            return True
        return None

    def evaluate_in(self, node, features, test):
        """True/False/None for a parsed node under one polarity."""
        if node[0] == "atom":
            return self.atom_in(node[1], node[2], features, test)
        combinator, parts = node
        values = [self.evaluate_in(part, features, test) for part in parts]
        if combinator == "all":
            if False in values:
                return False
            if None in values:
                return None
            return True
        if combinator == "any":
            if True in values:
                return True
            if None in values:
                return None
            return False
        if values[0] is None:
            return None
        return not values[0]

    def evaluate(self, predicate, package):
        """True/False/None across configs and test polarities."""
        if predicate not in self.parsed:
            self.parsed[predicate] = parse_cfg_predicate(predicate)
        node = self.parsed[predicate]
        values = [
            self.evaluate_in(node, config.get(package, set()), test)
            for config in self.configs
            for test in (True, False)
        ]
        if all(value is False for value in values):
            return False
        if any(value is True for value in values):
            return True
        return None


ARCH_WIDTH = {
    "x86_64": "64",
    "aarch64": "64",
    "x86": "32",
    "arm": "32",
    "aarch32": "32",
    "riscv64": "64",
    "riscv32": "32",
    "powerpc64": "64",
    "s390x": "64",
    "mips64": "64",
    "sparc64": "64",
}


# ---------------------------------------------------------------------------
# Module graph on facts: reachability + resolution inputs
# ---------------------------------------------------------------------------


class ModuleGraph:
    """File -> [(crate, module path)] for reachable files.

    Roots come from cargo metadata (every compiled target). Edges
    follow `mod` facts (sibling files or `#[path]`) and literal
    `include!` facts (tracked files only); inline scopes resolve
    per position from scope facts. Edges behind all-configs-off
    cfgs are pruned. Files map to several (crate, path) pairs when
    shared (notably tests/support/).
    """

    def __init__(self, root, files, facts, roots, atoms, prefixes=()):
        self.root = root
        self.present = set(files)
        self.facts = facts
        self.atoms = atoms
        self.prefixes = list(prefixes)
        self.modmap = {}
        self.includes = {}
        self.texts = {}
        self.starts = {}
        for path in files:
            text = read_root_text(root, facts, path)
            self.texts[path] = text
            self.starts[path] = line_starts(text)
        self.root_files = {rel for _, _, rel in roots}
        for crate, _kind, rel in roots:
            if rel in self.present:
                self.walk(crate, rel, [])
        self.index = {}
        for path, entries in self.modmap.items():
            for crate, prefix in entries:
                self.index.setdefault((crate, tuple(prefix)), path)
        self._resolve_cache = {}

    def sibling(self, mod_file, scope, name):
        directory = os.path.dirname(mod_file)
        base = os.path.basename(mod_file)
        # Children of `foo.rs` live in `foo/`; children of crate
        # roots and `mod.rs`/`lib.rs`/`main.rs` live alongside.
        # Inline scopes nest further (`mod t { mod u; }` in
        # `d/f.rs` looks in `d/f/t/u.rs`).
        if mod_file not in self.root_files and base not in (
            "mod.rs",
            "lib.rs",
            "main.rs",
        ):
            directory = os.path.join(directory, base[:-3])
        for segment in scope:
            directory = os.path.join(directory, segment)
        for candidate in (
            os.path.join(directory, name + ".rs"),
            os.path.join(directory, name, "mod.rs"),
        ):
            if candidate in self.present:
                return candidate
        return None

    def edge_on(self, predicates, package):
        """True unless a predicate is off in every checked config."""
        for predicate in predicates:
            value = self.atoms.evaluate(predicate, package)
            if value is None:
                raise Refusal(
                    "probe-unknown-cfg", f"on mod edge: {predicate[:60]}"
                )
            if value is False:
                return False
        return True

    def add_mapping(self, mod_file, crate, prefix):
        entries = self.modmap.setdefault(mod_file, [])
        if (crate, prefix) not in entries:
            entries.append((crate, list(prefix)))
            return True
        return False

    def walk(self, crate, mod_file, prefix):
        # Children are prefix-relative: a new (crate, prefix) mapping
        # re-walks them (shared files, e.g. tests/support/).
        if not self.add_mapping(mod_file, crate, prefix):
            return
        if mod_file not in self.facts:
            return
        entry = self.facts[mod_file]
        if not entry.get("parsed"):
            return
        for mod in entry.get("mods", []):
            if mod.get("inline"):
                continue
            if not self.edge_on(
                mod.get("direct_cfgs", []), package_of(mod_file, self.prefixes)
            ):
                continue
            scope = self.inline_scope_at(mod_file, mod.get("line", 0))
            path_attr = mod.get("path_attr")
            if path_attr:
                target = os.path.normpath(
                    os.path.join(os.path.dirname(mod_file), path_attr)
                )
                if target not in self.present:
                    raise Refusal(
                        "probe-path-missing",
                        f"{mod_file}:{mod.get('line')}: {path_attr[:60]}",
                    )
                self.walk(crate, target, prefix + scope + [mod["name"]])
                continue
            target = self.sibling(mod_file, scope, mod["name"])
            if target:
                self.walk(crate, target, prefix + scope + [mod["name"]])
        for include in entry.get("includes", []):
            target = os.path.normpath(
                os.path.join(os.path.dirname(mod_file), include["target"])
            )
            if target not in self.present:
                continue
            scope = self.inline_scope_at(mod_file, include.get("line", 0))
            self.includes.setdefault(target, []).append(
                (mod_file, prefix + scope)
            )
            self.walk(crate, target, prefix + scope)

    def inline_scope_at(self, path, line):
        """[names] of enclosing inline mods at a line (outer first)."""
        scopes = [
            scope
            for scope in self.facts[path].get("scopes", [])
            if scope.get("kind") == "mod"
            and scope.get("start_line", 0) <= line <= scope.get("end_line", 0)
        ]
        scopes.sort(key=lambda scope: scope.get("id", 0))
        return [scope["name"] for scope in scopes]

    def modules_of(self, path, pos=None):
        """[(crate, segments)] for a file, extending into inline mods."""
        if path not in self.modmap:
            return []
        if pos is None:
            return [(crate, list(prefix)) for crate, prefix in self.modmap[path]]
        line = line_of(self.starts[path], pos)
        scope = self.inline_scope_at(path, line)
        return [
            (crate, list(prefix) + scope)
            for crate, prefix in self.modmap[path]
        ]

    def uses_of(self, path):
        """Use facts for a file (empty when unparsed)."""
        return self.facts[path].get("uses", [])

    def bindings_of(self, path):
        """{bound: [entries]} for a file's uses (globs aside).

        Each entry carries its use's lexical owner (`_modules`,
        `_anon`): only top-level uses resolve file-wide.
        """
        bindings = {}
        for use in self.uses_of(path):
            for entry in use.get("entries", []):
                bound = entry.get("bound", "")
                if not bound or entry.get("glob"):
                    continue
                scoped = dict(entry)
                scoped["_modules"] = use.get("modules", [])
                scoped["_anon"] = use.get("anon")
                bindings.setdefault(bound, []).append(scoped)
        return bindings

    def decl_candidates(self, path, name, crate, scope, kinds=None):
        """Module-level decls named `name` in exactly (crate, scope)."""
        out = []
        for decl in self.facts[path].get("decls", []):
            if decl.get("name") != name:
                continue
            if kinds is not None and decl.get("kind") not in kinds:
                continue
            if decl.get("anon") is not None:
                continue
            for mapped_crate, prefix in self.modules_of(path):
                if mapped_crate != crate:
                    continue
                if list(prefix) + list(decl.get("modules", [])) == list(scope):
                    out.append(decl)
                    break
        return out

    def shadow_candidates(self, path, pos, name, crate, scope):
        """Decls shadowing `name` at pos (lexical: module + blocks)."""
        if pos is None:
            chain = set()
        else:
            line = line_of(self.starts[path], pos)
            chain = {
                scope_row["id"]
                for scope_row in self.facts[path].get("scopes", [])
                if scope_row.get("kind") == "block"
                and scope_row.get("start_line", 0)
                <= line
                <= scope_row.get("end_line", 0)
            }
        out = []
        for decl in self.facts[path].get("decls", []):
            if decl.get("name") != name:
                continue
            anon = decl.get("anon")
            if anon is not None and anon not in chain:
                continue
            for mapped_crate, prefix in self.modules_of(path):
                if mapped_crate != crate:
                    continue
                if list(prefix) + list(decl.get("modules", [])) == list(scope):
                    out.append(decl)
                    break
        return out

    def resolve_module(self, crate, segments):
        """File holding a module path, or None (first mapping wins)."""
        return self.index.get((crate, tuple(segments)))


# ---------------------------------------------------------------------------
# Use-path resolution on facts (algorithms kept, inputs exact)
# ---------------------------------------------------------------------------


def is_top_scope(modules, anon):
    """True for file-top scope (no inline modules, no block)."""
    return not modules and anon is None


def use_is_top_level(use):
    """True when a `use` fact sits at its file's top module scope."""
    return is_top_scope(use.get("modules", []), use.get("anon"))


def entry_is_top_level(entry):
    """True when a bound entry's `use` sits at file-top scope."""
    return is_top_scope(entry.get("_modules", []), entry.get("_anon"))


def expand_glob_binding(graph, module_file, use, entry, ident, markers):
    """Candidate paths when a top-level glob re-exports `ident`.

    Split-layout shape (`pub use self::child::*`): the glob binds
    `ident` only when the target module declares it at its marker
    line — same exactness as explicit bindings, so ambiguity still
    refuses downstream. Only self-/super-/crate-rooted prefixes
    (module paths); bare prefixes stay skipped, methods never bind
    through imports.
    """
    if "::" in ident:
        return []
    prefix = list(entry.get("segments", []))
    if not prefix or prefix[0] not in ("self", "super", "crate"):
        return []
    starts = graph.starts[module_file]
    out = []
    for mod_crate, mod_scope in graph.modules_of(module_file):
        defining = list(mod_scope) + graph.inline_scope_at(
            module_file, use["line"]
        )
        if prefix[0] == "crate":
            abs_path = prefix[1:]
        elif prefix[0] == "self":
            abs_path = defining + prefix[1:]
        else:
            depth = 0
            while depth < len(prefix) and prefix[depth] == "super":
                depth += 1
            if depth > len(defining):
                continue
            abs_path = defining[: len(defining) - depth] + prefix[depth:]
        target_file = graph.resolve_module(mod_crate, abs_path)
        if target_file is None:
            continue
        decls = graph.decl_candidates(target_file, ident, mod_crate, abs_path)
        if len(decls) != 1:
            continue
        key = (target_file, ident)
        if key not in markers or markers[key] != decls[0]["line"]:
            continue
        # Return the glob's own prefix spelling: downstream resolution
        # interprets self-/super-/crate-rooted paths against the
        # defining scope, exactly like explicit bindings.
        pos = starts[use["line"] - 1]
        out.append((prefix + [ident], use.get("is_pub", False), pos))
    return out


def find_module_imports(graph, module_file, ident, unscoped_hits, markers=None):
    """[(segments, is_pub, pos)] binding `ident` in a module file.

    Non-top-level imports are never followed (their scope is not
    resolved): each is skipped and recorded in `unscoped_hits` as
    (file, ident), `pub` or not — a `pub use` inside an inline
    module must never answer for a sibling namespace. Only
    top-level imports are module-namespace facts. Top-level globs
    expand through their marker-verified target declaration (see
    `expand_glob_binding`); without markers they stay skipped.
    """
    starts = graph.starts[module_file]
    found = []
    for use in graph.uses_of(module_file):
        for entry in use.get("entries", []):
            if entry.get("leading_colon"):
                continue
            if entry.get("glob"):
                if markers is None:
                    continue
                if not use_is_top_level(use):
                    unscoped_hits.add((module_file, ident))
                    continue
                found.extend(
                    expand_glob_binding(
                        graph, module_file, use, entry, ident, markers
                    )
                )
                continue
            if entry.get("bound") != ident:
                continue
            if not use_is_top_level(use):
                unscoped_hits.add((module_file, ident))
                continue
            pos = starts[use["line"] - 1]
            found.append(
                (entry["segments"], use.get("is_pub", False), pos)
            )
    return found


def resolve_use_path(graph, lib_crate, dep_edges, path, pos, segments, markers, seen=None,
                     *, unscoped_hits):
    """Marker key (file, item) a use-path names, or None.

    Exact path resolution against the module graph with marker
    cross-checks; anything unresolvable returns None (never a
    guess). Local paths that cannot resolve record
    `unscoped_hits` (refusal rows, never silent); foreign paths
    return None quietly. Shared files resolve under every
    mapping: agreement or a typed refusal. Skipped non-top-level
    bindings are recorded in `unscoped_hits` (required keyword;
    pass a set).
    """
    if not segments or "*" in segments:
        return None
    if seen is None:
        seen = set()
    # Backstop only: every recursion consumes an existing path, so
    # legitimate chains are a handful deep (seen-guard ends cycles).
    if len(seen) > 12:
        return None
    key = (path, tuple(segments))
    if key in seen:
        return None
    seen = seen | {key}
    mappings = graph.modules_of(path, pos)
    if not mappings:
        return None
    results = set()
    for crate, scope in mappings:
        cache_key = (path, crate, tuple(scope), tuple(segments), frozenset(seen))
        if cache_key in graph._resolve_cache:
            hit, cached_hits = graph._resolve_cache[cache_key]
            unscoped_hits.update(cached_hits)
        else:
            before = set(unscoped_hits)
            hit = resolve_under(
                graph, lib_crate, dep_edges, path, pos, crate, scope,
                segments, markers, seen, unscoped_hits,
            )
            graph._resolve_cache[cache_key] = (hit, frozenset(unscoped_hits - before))
        if hit is not None:
            results.add(hit)
    if not results:
        return None
    if len(results) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity",
            f"{path} {'::'.join(segments)} -> {sorted(results)}",
        )
    return results.pop()


def resolve_under(graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen,
                  unscoped_hits):
    """Single-mapping resolution; None when foreign/unresolvable.

    Absolute (provably local) prefixes that do not resolve
    record `unscoped_hits`; bare-first misses stay silent
    unless a local interpretation was attempted and blocked.
    """
    first = segments[0]
    if first == "crate":
        crate_root, rest = crate, segments[1:]
    elif first == "self":
        crate_root, rest = crate, scope + segments[1:]
    elif first == "super":
        depth = 0
        while depth < len(segments) and segments[depth] == "super":
            depth += 1
        if depth > len(scope):
            return None
        crate_root, rest = crate, scope[: len(scope) - depth] + segments[depth:]
    elif first == lib_crate and (
        crate == lib_crate or lib_crate in dep_edges.get(crate, set())
    ):
        crate_root, rest = lib_crate, segments[1:]
    elif len(segments) == 1:
        return resolve_bare_name(
            graph, lib_crate, dep_edges, path, pos, crate, scope, first, markers, seen,
            unscoped_hits,
        )
    else:
        return resolve_bare_first(
            graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen,
            unscoped_hits,
        )
    if not rest:
        return None
    module_file = graph.resolve_module(crate_root, rest[:-1])
    if module_file is None:
        # Absolute paths (crate/self/super/lib-crate) are
        # provably local: an unresolvable module prefix —
        # inline tails or otherwise — refuses, never None.
        unscoped_hits.add((path, segments[-1]))
        return None
    return resolve_in_module(
        graph, lib_crate, dep_edges, module_file, rest[-1], markers, seen,
        crate, scope, crate_root, rest[:-1],
        unscoped_hits,
    )


def resolve_bare_name(graph, lib_crate, dep_edges, path, pos, crate, scope, name, markers, seen,
                      unscoped_hits):
    """Marker key for single-segment `use Name`, or None.

    Non-top-level bindings are skipped and recorded in
    `unscoped_hits` instead of resolved.
    """
    module_file = graph.resolve_module(crate, scope)
    if module_file is not None:
        decls = graph.decl_candidates(module_file, name, crate, scope)
        if len(decls) == 1:
            key = (module_file, name)
            if key in markers and markers[key] == decls[0]["line"]:
                return key
            return None
    for entry in graph.bindings_of(path).get(name, []):
        if entry.get("leading_colon"):
            continue
        if not entry_is_top_level(entry):
            unscoped_hits.add((path, name))
            continue
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, entry["segments"], markers, seen,
            unscoped_hits=unscoped_hits,
        )
        if hit is not None:
            return hit
    return None


def module_file_for(graph, crate, segments):
    """File holding a module path with a possible inline tail."""
    for cut in range(len(segments), -1, -1):
        if graph.resolve_module(crate, segments[:cut]) is None:
            continue
        tail = segments[cut:]
        if not tail:
            return graph.resolve_module(crate, segments[:cut])
        found = descend_inline(graph, crate, segments[:cut], tail)
        if found is not None:
            return found
        return None
    return None


def resolve_module_file(graph, lib_crate, dep_edges, crate, scope, segments):
    """(file, crate, segments) for an absolute-ized module path."""
    if not segments:
        file = graph.resolve_module(crate, scope)
        return (file, crate, list(scope)) if file else None
    first = segments[0]
    if first == "crate":
        base_crate, base = crate, list(segments[1:])
    elif first == "self":
        base_crate, base = crate, list(scope) + list(segments[1:])
    elif first == "super":
        depth = 0
        while depth < len(segments) and segments[depth] == "super":
            depth += 1
        if depth > len(scope):
            return None
        base_crate = crate
        base = list(scope)[: len(scope) - depth] + list(segments[depth:])
    elif first == lib_crate and (
        crate == lib_crate or lib_crate in dep_edges.get(crate, set())
    ):
        base_crate, base = lib_crate, list(segments[1:])
    else:
        base_crate, base = crate, list(scope) + list(segments)
    file = module_file_for(graph, base_crate, base)
    if file is None:
        return None
    return file, base_crate, base


def resolve_bare_first(graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen,
                       unscoped_hits):
    """Marker key for `use Name::rest`, or None.

    The first segment resolves in scope: a child module, a
    same-module declared item (variants through enums), or one of
    the file's own imports (all bindings must agree). Anything
    else is an extern crate (foreign). Import bindings resolve
    SEMANTICALLY (bound module or item first), never by textual
    substitution (which grows segments without bound on alias
    cycles).
    """
    first, rest = segments[0], segments[1:]
    # (i) Child module (file-backed only): descend, then the item.
    # Inline tails refuse (unmodeled namespace); the branches
    # below still try decls and own imports.
    prefix = scope + [first] + rest[:-1]
    if inline_traversed(graph, crate, prefix):
        unscoped_hits.add((path, segments[-1]))
    else:
        target = module_file_for(graph, crate, prefix)
        if target is not None:
            hit = resolve_in_module(
                graph, lib_crate, dep_edges, target, rest[-1], markers, seen,
                crate, scope, crate, prefix,
                unscoped_hits,
            )
            if hit is not None:
                return hit
    # (ii) Same-module declared item (variants through enums).
    scope_file = graph.resolve_module(crate, scope)
    if scope_file is not None:
        decls = graph.decl_candidates(scope_file, first, crate, scope)
        if len(decls) == 1:
            key = (scope_file, first)
            if key in markers and markers[key] == decls[0]["line"] and rest:
                return key
            return None
    # (iii) The file's own imports: resolve the bound path first.
    # A bound module continues with `rest`; a bound item names
    # itself (`Name::rest` can only be enum::variant then, which
    # the clean-tree precheck guarantees).
    bindings = graph.bindings_of(path).get(first, [])
    results = set()
    for entry in bindings:
        if entry.get("leading_colon"):
            continue
        if not entry_is_top_level(entry):
            unscoped_hits.add((path, first))
            continue
        bound = entry["segments"]
        located = resolve_module_file(
            graph, lib_crate, dep_edges, crate, scope, list(bound)
        )
        if located is not None:
            _, mod_crate, mod_segs = located
            extended = mod_segs + rest[:-1]
            if inline_traversed(graph, mod_crate, extended):
                unscoped_hits.add((path, segments[-1]))
                continue
            deeper = module_file_for(graph, mod_crate, extended)
            if deeper is not None:
                hit = resolve_in_module(
                    graph, lib_crate, dep_edges, deeper, rest[-1],
                    markers, seen, crate, scope,
                    mod_crate, extended,
                    unscoped_hits,
                )
                if hit is not None:
                    results.add(hit)
            continue
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, bound, markers, seen,
            unscoped_hits=unscoped_hits,
        )
        if hit is not None:
            results.add(hit)
    if len(results) > 1:
        raise Refusal(
            "probe-cfg-import-ambiguity",
            f"{path} {'::'.join(segments)}",
        )
    if results:
        return results.pop()
    return None


def inline_traversed(graph, crate, segments):
    """True when a module path needs inline tails to resolve.

    The path verifies through inline modules (module_file_for)
    but has no file-backed mapping (resolve_module): following
    it would answer from file-wide facts for an inline
    namespace, so callers refuse instead of resolving.
    """
    if graph.resolve_module(crate, segments) is not None:
        return False
    return module_file_for(graph, crate, segments) is not None


def descend_inline(graph, crate, prefix, segments):
    """Module file after verifying inline child segments, or None."""
    module_file = graph.resolve_module(crate, prefix)
    if module_file is None:
        return None
    if not segments:
        return module_file
    inline = {
        mod["name"]
        for mod in graph.facts[module_file].get("mods", [])
        if mod.get("inline")
    }
    for segment in segments:
        if segment not in inline:
            return None
    return module_file


def resolve_in_module(graph, lib_crate, dep_edges, module_file, ident, markers, seen,
                      use_crate, use_scope, target_crate, target_segments,
                      unscoped_hits):
    """Marker key for `ident` in a module file, following imports.

    `pub use` hops always; private-import hops only when the
    hop's module is an ancestor-or-self of the use site (exact
    child-visibility: descendants see ancestor privates through
    any path spelling, others get E0603). Followed paths resolve
    relative to their DEFINING module. Shared files: agreement
    across mappings or a typed refusal. Skipped non-top-level
    imports (`pub` or not) are recorded in `unscoped_hits`.
    """
    if (module_file, ident) in seen:
        return None
    seen.add((module_file, ident))
    decls = graph.decl_candidates(
        module_file, ident, target_crate, target_segments
    )
    if len(decls) == 1:
        key = (module_file, ident)
        if key in markers and markers[key] == decls[0]["line"]:
            return key
        return None
    bindings = find_module_imports(graph, module_file, ident, unscoped_hits, markers)
    if not bindings:
        return None
    mappings = graph.modules_of(module_file)
    if not mappings:
        return None
    starts = graph.starts[module_file]
    results = set()
    for target, is_pub, use_pos in bindings:
        for mod_crate, mod_scope in mappings:
            # The import's defining scope (file mapping extended
            # with its inline scope) governs both visibility and
            # the followed path's relative segments.
            defining = list(mod_scope) + graph.inline_scope_at(
                module_file, line_of(starts, use_pos)
            )
            if not is_pub and not (
                mod_crate == use_crate
                and use_scope[: len(defining)] == defining
            ):
                continue
            hit = resolve_under(
                graph, lib_crate, dep_edges, module_file, use_pos,
                mod_crate, defining, target, markers, seen,
                unscoped_hits,
            )
            if hit is not None:
                results.add(hit)
    if len(results) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity",
            f"{module_file} import {ident}",
        )
    return results.pop() if results else None


# ---------------------------------------------------------------------------
# Visibility + const/model inputs on facts
# ---------------------------------------------------------------------------


def resolve_bare_at(graph, lib_crate, dep_edges, path, pos, ident, markers, unscoped_hits):
    """'marker', 'twin', or None for a bare ident at a position.

    General lexical name resolution (patterns, bare mentions,
    opaque macro idents): same-module declarations shadow
    everything (lexical: blocks nest, siblings do not); explicit
    imports shadow globs (each resolved exactly); globs resolve
    through their target module's declarations unless the base
    crosses inline modules (refused). File-level
    over-approximation across cfg-alternatives (any-marker
    wins): sound for recall, with each row reviewed for
    precision. Shared-file disagreement refuses. Non-top-level
    bindings are never followed (imports resolve by scope, which
    is refused, never guessed): skipped same-named bindings are
    recorded in `unscoped_hits` as (file, ident), as are
    file-wide resolutions for mentions inside inline modules.
    """
    mappings = graph.modules_of(path, pos)
    verdicts = set()
    for crate, scope in mappings:
        module_file = module_file_for(graph, crate, scope)
        if module_file is None:
            continue
        decls = graph.shadow_candidates(
            module_file, pos if module_file == path else None,
            ident, crate, scope,
        )
        if len(decls) > 1:
            raise Refusal("probe-shadow-ambiguous", f"{path} decl {ident}")
        if not decls:
            continue
        key = (module_file, ident)
        if key in markers and markers[key] == decls[0]["line"]:
            verdicts.add("marker")
        else:
            verdicts.add("twin")
    if len(verdicts) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity", f"{path} decl {ident}"
        )
    if verdicts:
        return verdicts.pop()
    in_mod = bool(graph.inline_scope_at(path, line_of(graph.starts[path], pos)))
    explicit_twin = False
    for entry in graph.bindings_of(path).get(ident, []):
        if entry.get("leading_colon"):
            continue
        if not entry_is_top_level(entry):
            unscoped_hits.add((path, ident))
            continue
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, entry["segments"], markers,
            unscoped_hits=unscoped_hits,
        )
        if hit is not None and hit[1] == ident:
            if in_mod:
                unscoped_hits.add((path, ident))
                continue
            return "marker"
        explicit_twin = True
    for use in graph.uses_of(path):
        for entry in use.get("entries", []):
            if not entry.get("glob") or entry.get("leading_colon"):
                continue
            base = entry["segments"]
            for crate, scope in mappings:
                located = resolve_module_file(
                    graph, lib_crate, dep_edges, crate, scope, list(base)
                )
                if located is None:
                    continue
                target, target_crate, target_segs = located
                if inline_traversed(graph, target_crate, target_segs):
                    unscoped_hits.add((path, ident))
                    continue
                decls = graph.decl_candidates(
                    target, ident, target_crate, target_segs
                )
                if len(decls) != 1:
                    continue
                if not use_is_top_level(use):
                    unscoped_hits.add((path, ident))
                    continue
                if (target, ident) in markers and markers[(target, ident)] == decls[0]["line"]:
                    if in_mod:
                        unscoped_hits.add((path, ident))
                        continue
                    return "marker"
                explicit_twin = True
    if explicit_twin:
        return "twin"
    return None


def mirrored_const_idents(graph, mirrors, markers):
    """{ident} for mirrored items declared as `const`."""
    consts = set()
    for old_file, item in mirrors:
        if "::" in item or not item[:1].isupper():
            continue
        line = markers.get((old_file, item))
        if line is None:
            continue
        decls = [
            decl
            for decl in graph.facts[old_file].get("decls", [])
            if decl.get("name") == item and decl.get("line") == line
        ]
        if len(decls) == 1 and decls[0].get("kind") == "const":
            consts.add(item)
    return consts


def fn_returners(graph, files, scopes):
    """{scope: {fn_name}} for lib fns mentioning a scope in sigs.

    Direct signature mentions only (parameters, returns,
    bounds): the textual alias-chase never fired, and exact
    mentions cover the real cross-crate shape.
    """
    found = {scope: set() for scope in scopes}
    for path in files:
        if not path.startswith("src/"):
            continue
        for sig in graph.facts[path].get("sig_mentions", []):
            name = sig.get("name", "")
            if not name:
                continue
            for mention in sig.get("mentions", []):
                if mention in found:
                    found[mention].add(name)
    return found


def off_and_unknown(graph, atoms, prefixes, path):
    """({line: reason}, [(start, end, predicate)]) for cfg regions."""
    entry = graph.facts[path]
    package = package_of(path, prefixes)
    off = {}
    unknown = []
    for region in entry.get("cfg_regions", []):
        predicate = region.get("predicate", "")
        value = atoms.evaluate(predicate, package)
        if value is False:
            reason = f"cfg-off:{predicate.strip()}"
            for number in range(region["start_line"], region["end_line"] + 1):
                off.setdefault(number, reason)
        elif value is None:
            unknown.append(
                (region["start_line"], region["end_line"], predicate.strip())
            )
    return off, unknown


def scan_refusals(files, graph, atoms, prefixes, item_of):
    """Typed refusal rows for mentions in code rustc never checks."""
    rows = []
    for path in files:
        entry = graph.facts[path]
        if not entry.get("parsed"):
            rows.extend(parse_failed_rows(graph, path, item_of))
            continue
        off, unknown = off_and_unknown(graph, atoms, prefixes, path)
        doctests = [
            (row["start_line"], row["end_line"])
            for row in entry.get("doctests", [])
        ]
        doctest_lines = {
            number
            for start, end in doctests
            for number in range(start, end + 1)
        }
        mentions = [
            (hit["ident"], hit["line"])
            for hit in entry.get("occurrences", [])
        ] + [
            (hit["ident"], hit["line"])
            for hit in entry.get("macro_idents", [])
        ] + [
            (seg["ident"], seg["line"])
            for token_path in entry.get("macro_paths", [])
            for seg in token_path.get("segments", [])
            if seg["ident"] in item_of
        ]
        for ident, number in mentions:
            if ident not in item_of:
                raise Refusal("probe-facts-mirrors", f"{path}:{number} {ident}")
            item = item_of[ident]
            if number in off:
                rows.append((path, number, "R", item, off[number]))
                continue
            for start, end, predicate in unknown:
                if start <= number <= end:
                    raise Refusal(
                        "probe-unknown-cfg",
                        f"{path}:{number} {predicate[:60]} mentions {ident}",
                    )
        if doctest_lines:
            lines = graph.texts[path].splitlines()
            for number in sorted(doctest_lines):
                if number - 1 >= len(lines):
                    continue
                for ident in sorted(
                    word_matches(item_of, lines[number - 1])
                ):
                    rows.append((path, number, "R", item_of[ident], "doctest"))
        for link in entry.get("doc_links", []):
            if link["line"] in doctest_lines:
                continue
            for ident in sorted(set(link["idents"])):
                if ident not in item_of:
                    raise Refusal("probe-facts-mirrors", f"{path} doc {ident}")
                rows.append(
                    (path, link["line"], "R", item_of[ident], "doc-mention")
                )
    return rows


def word_matches(idents, line):
    """{ident} with a word-boundary match on a byte line.

    Mirrored idents are ASCII, so byte regexes match exactly what
    the decoded text would (and never trip on multibyte spans).
    """
    if isinstance(line, str):
        line = line.encode("utf-8")
    return {
        found
        for found in idents
        if re.search(
            rb"\b" + re.escape(found.encode("utf-8")) + rb"\b", line
        )
    }


def parse_failed_rows(graph, path, item_of):
    """Conservative word-match R rows for an unparsed file."""
    rows = []
    for number, line in enumerate(graph.texts[path].splitlines(), 1):
        for ident in sorted(word_matches(item_of, line)):
            rows.append((path, number, "R", item_of[ident], "parse-failed"))
    return rows


def scan_uncompiled(files, graph, item_of, skip_lines=()):
    """R rows for mirrored mentions in unreachable files.

    `why` distinguishes files outside every target root
    (separate workspace, spike/, strays) from cfg-pruned ones.
    Lines already R-flagged keep their rows (no duplicates).
    """
    skip = set(skip_lines)
    rows = []
    for path in files:
        if graph.modules_of(path):
            continue
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        if path.startswith("crates/ebpf/"):
            why = "not-compiled:separate-workspace"
        elif path.startswith("spike/"):
            why = "not-compiled:spike"
        else:
            why = "not-compiled:unreachable"
        mentions = [
            (hit["ident"], hit["line"])
            for hit in entry.get("occurrences", [])
        ] + [
            (hit["ident"], hit["line"])
            for hit in entry.get("macro_idents", [])
        ] + [
            (seg["ident"], seg["line"])
            for token_path in entry.get("macro_paths", [])
            for seg in token_path.get("segments", [])
            if seg["ident"] in item_of
        ]
        for ident, number in sorted(set(mentions)):
            if (path, number) in skip:
                continue
            if ident not in item_of:
                raise Refusal("probe-facts-mirrors", f"{path}:{number} {ident}")
            rows.append((path, number, "R", item_of[ident], why))
    return rows


def scan_pattern_consts(files, graph, lib_crate, dep_edges, markers,
                        consts, item_of, skip_lines=()):
    """U rows for visible mirrored consts in pattern positions.

    Renaming a const turns its pattern uses into bindings silently
    (no error), so these are found structurally: syn-classified
    const candidates in every refutable pattern (match arms,
    `let ... else`, if/while-let, `matches!`), with marker
    visibility at that point. Lines in skip_lines (already
    R-rowed) are left alone.
    """
    skip = set(skip_lines)
    rows = []
    for path in files:
        if not graph.modules_of(path):
            continue
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        starts = graph.starts[path]
        for pattern in entry.get("patterns", []):
            for const in pattern.get("consts", []):
                word, number = const["ident"], const["line"]
                if word not in consts:
                    continue
                if (path, number) in skip:
                    continue
                pos = starts[number - 1]
                unscoped = set()
                verdict = resolve_bare_at(
                    graph, lib_crate, dep_edges, path, pos, word, markers,
                    unscoped,
                )
                if unscoped:
                    rows.append(
                        (path, number, "R", item_of[word], "use-scope-unmodeled")
                    )
                elif verdict == "marker":
                    rows.append((path, number, "U", item_of[word]))
    return rows


def attribute_separate_crates(files, graph, lib_crate, dep_edges, mirrors,
                              markers, prefixes, item_of, skip_lines=()):
    """(U rows, R rows) for the lib's own separate-crate targets.

    Cargo skips dependents of the failed lib, so bins, tests,
    examples and benches never error in probe runs. Their callers
    resolve exactly instead: imports and qualified paths through
    the module graph (U), method calls with scope or signature
    evidence (R, reviewed), otherwise unresolvable bare mentions
    (R). Member crates compiled independently need nothing (a
    mention without an error there is foreign). Returns
    (u_rows, r_rows).
    """
    lib_package = package_of("src/lib.rs", prefixes)
    bare_of = {item: item for _, item in mirrors if "::" not in item}
    method_of = {}
    scope_of = {}
    for _, item in mirrors:
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            method_of[name] = item
            scope_of[name] = scope
    scopes = set(scope_of.values())
    returners = fn_returners(graph, files, scopes)
    targets = []
    for path in files:
        mappings = graph.modules_of(path)
        if not mappings:
            continue
        if any(crate == lib_crate for crate, _ in mappings):
            continue
        if package_of(path, prefixes) != lib_package:
            continue
        targets.append(path)
    skip = set(skip_lines)
    u_rows, r_rows = [], []
    for path in targets:
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        starts = graph.starts[path]
        # Imports resolving to markers.
        for use in graph.uses_of(path):
            for um_entry in use.get("entries", []):
                segments = um_entry.get("segments", [])
                if not segments or um_entry.get("glob") or um_entry.get("leading_colon"):
                    continue
                number = use["line"]
                if not use_is_top_level(use) and segments[-1] in item_of:
                    if (path, number) not in skip:
                        r_rows.append(
                            (
                                path, number, "R", item_of[segments[-1]],
                                "use-scope-unmodeled",
                            )
                        )
                    continue
                unscoped = set()
                key = resolve_use_path(
                    graph, lib_crate, dep_edges, path, starts[use["line"] - 1],
                    segments, markers, unscoped_hits=unscoped,
                )
                if unscoped:
                    item = key[1] if key is not None else item_of.get(segments[-1])
                    if item is not None and (path, number) not in skip:
                        r_rows.append(
                            (
                                path, number, "R", item,
                                "use-scope-unmodeled",
                            )
                        )
                    continue
                if key is None:
                    continue
                _, item = key
                if "::" in item:
                    raise Refusal("probe-method-import", f"{path} {item}")
                if (path, number) not in skip:
                    u_rows.append((path, number, "U", item))
        # Qualified paths: longest module prefix, then head-marker
        # rule (enum::variant names the enum; Scope::method names
        # both). Use statements hold their own import rows.
        for qualified in entry.get("qualified_paths", []):
            segments = qualified.get("segments", [])
            number = qualified.get("line", 0)
            if (path, number) in skip:
                continue
            pos = starts[number - 1]
            unscoped = set()
            key = resolve_use_path(
                graph, lib_crate, dep_edges, path, pos,
                segments, markers, unscoped_hits=unscoped,
            )
            if unscoped:
                item = key[1] if key is not None else item_of.get(segments[-1])
                if item is not None:
                    r_rows.append((path, number, "R", item, "use-scope-unmodeled"))
                continue
            if key is not None:
                u_rows.append((path, number, "U", key[1]))
                continue
            head, rest = segments[0], segments[1:]
            head_unscoped = set()
            head_hit = resolve_use_path(
                graph, lib_crate, dep_edges, path, pos,
                [head], markers, unscoped_hits=head_unscoped,
            )
            if head_unscoped:
                item = head_hit[1] if head_hit is not None else item_of.get(head)
                if item is not None:
                    r_rows.append((path, number, "R", item, "use-scope-unmodeled"))
                continue
            if head_hit is None:
                continue
            u_rows.append((path, number, "U", head_hit[1]))
            if len(rest) == 1 and rest[0] in method_of:
                if head_hit[1] == scope_of[rest[0]]:
                    u_rows.append((path, number, "U", method_of[rest[0]]))
        # Bare mentions of bare items (unqualified path positions).
        for hit in entry.get("occurrences", []):
            if hit.get("class") != "path" or hit.get("qualified"):
                continue
            ident, number = hit["ident"], hit["line"]
            if ident not in bare_of:
                continue
            if (path, number) in skip:
                continue
            unscoped = set()
            verdict = resolve_bare_at(
                graph, lib_crate, dep_edges, path, starts[number - 1],
                ident, markers, unscoped,
            )
            if unscoped:
                r_rows.append(
                    (path, number, "R", ident, "use-scope-unmodeled")
                )
            elif verdict == "marker":
                u_rows.append((path, number, "U", ident))
            elif verdict is None:
                r_rows.append(
                    (path, number, "R", ident, "cross-crate-bare-unresolved")
                )
        # Method calls: R only with scope or returner evidence.
        for name, item in method_of.items():
            scope = scope_of[name]
            scope_named = any(
                hit["ident"] == scope for hit in entry.get("occurrences", [])
            )
            returner_called = any(
                hit["ident"] in returners.get(scope, set())
                and hit.get("class") in ("path", "call")
                for hit in entry.get("occurrences", [])
            )
            if not scope_named and not returner_called:
                continue
            for hit in entry.get("occurrences", []):
                if hit.get("class") != "call" or hit["ident"] != name:
                    continue
                number = hit["line"]
                if (path, number) in skip:
                    continue
                r_rows.append(
                    (path, number, "R", item, "cross-crate-method-unproven")
                )
    return u_rows, r_rows


def macro_invoked_names(graph, files, skip):
    """Macro names called from compiled lines (skip-aware)."""
    names = set()
    for path in files:
        if not graph.modules_of(path):
            continue
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        for mac in entry.get("macros", []):
            if mac.get("kind") != "call":
                continue
            if (path, mac.get("line", 0)) in skip:
                continue
            if mac.get("name"):
                names.add(mac["name"])
    return names


def audit_macro_impls(graph, files, bare_idents, skip):
    """Refuse compiled `impl`-holding macros naming bare mirrors.

    An expansion defining `impl Mirror` breaks silently when the
    declaration is renamed (the original-name error spans the
    mention-less call site), so any live occurrence stops loudly.
    """
    invoked = macro_invoked_names(graph, files, skip)
    for path in files:
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        reachable = bool(graph.modules_of(path))
        idents = entry.get("macro_idents", [])
        token_hits = [
            (hit.get("macro"), hit.get("context"), hit.get("ident"))
            for hit in idents
        ]
        for token_path in entry.get("macro_paths", []):
            for seg in token_path.get("segments", []):
                token_hits.append(
                    (
                        token_path.get("macro"),
                        token_path.get("context"),
                        seg["ident"],
                    )
                )
        for mac in entry.get("macros", []):
            if "impl" not in mac.get("item_keywords", []):
                continue
            # NOTE: cfg-bearing macros are NOT skipped: an `impl`
            # behind `#[cfg(...)]` still breaks the configs where it
            # expands, so it refuses like any other impl.
            name, line = mac.get("name", ""), mac.get("line", 0)
            if mac.get("kind") == "def":
                if name not in invoked:
                    continue
                if not any(
                    macro == name
                    and context == "def-body"
                    and ident in bare_idents
                    for macro, context, ident in token_hits
                ):
                    continue
                raise Refusal(
                    "probe-macro-impl-candidate", f"{path}:{line} {name}"
                )
            else:
                if not reachable or (path, line) in skip:
                    continue
                if not any(
                    macro == name
                    and context == "arg"
                    and ident in bare_idents
                    for macro, context, ident in token_hits
                ):
                    continue
                raise Refusal("probe-macro-arg-impl", f"{path}:{line} {name}")


def macro_opaque_rows(graph, files, item_of, consts, lib_crate, dep_edges, markers,
                      skip, u_shadow):
    """R rows for mirrored idents in compiled macro tokens.

    Only const idents row: every other class either errors
    through the compiler (shadowed below) or cannot be ours
    there (locals, fields, stringified DSL words). `stringify!`
    is the exception (it consumes its idents silently), unless
    a local macro shadows the builtin. Argument idents resolving
    to a twin (not the marker) never row: the opaque mention
    names something else. Definition bodies keep theirs (they
    resolve at unknown expansion sites). Unchecked regions keep
    all idents (nothing compiles there to verify them).
    Compiler-verified positions (a U row for the same
    path+line+item) need no review hint and are dropped.
    """
    invoked = macro_invoked_names(graph, files, skip)
    opaque = set()
    stringify_shadowed = False
    for path in files:
        for row in graph.facts[path].get("unclassified", []):
            if row.get("reason") == "matches-pattern-opaque":
                opaque.add((path, row.get("detail", "")))
        for mac in graph.facts[path].get("macros", []):
            if mac.get("kind") == "def" and mac.get("name") == "stringify":
                stringify_shadowed = True
    rows = []
    for path in files:
        if not graph.modules_of(path):
            continue
        entry = graph.facts[path]
        if not entry.get("parsed"):
            continue
        token_hits = list(entry.get("macro_idents", []))
        for token_path in entry.get("macro_paths", []):
            for seg in token_path.get("segments", []):
                token_hits.append(
                    {
                        "ident": seg["ident"],
                        "line": seg["line"],
                        "macro": token_path.get("macro", ""),
                        "context": token_path.get("context", ""),
                        "path": True,
                    }
                )
        for hit in token_hits:
            ident, number = hit["ident"], hit["line"]
            if (path, number) in skip:
                continue
            if ident not in item_of:
                # Paths carry foreign heads (`d::LIMIT`); lone
                # idents never do, so those still refuse.
                if hit.get("path"):
                    continue
                raise Refusal("probe-facts-mirrors", f"{path}:{number} {ident}")
            if ident not in consts and not (
                hit.get("macro") == "stringify" and not stringify_shadowed
            ):
                continue
            # Definition bodies resolve at their (unknown)
            # expansion sites, never at the def; only argument
            # idents resolve lexically and can twin-drop.
            twin_drop = False
            if hit.get("context") != "def-body":
                unscoped = set()
                verdict = resolve_bare_at(
                    graph, lib_crate, dep_edges, path,
                    graph.starts[path][number - 1], ident, markers,
                    unscoped,
                )
                twin_drop = not unscoped and verdict == "twin"
            if twin_drop:
                continue
            item = item_of[ident]
            if (path, number, item) in u_shadow:
                continue
            if hit.get("context") == "def-body":
                if hit.get("macro") in invoked:
                    reason = f"macro-def-opaque:{hit["macro"]}"
                else:
                    reason = f"macro-unexpanded:{hit["macro"]}"
            else:
                reason = f"macro-arg-opaque:{hit["macro"]}"
                if (path, hit.get("macro", "")) in opaque:
                    reason = f"macro-pattern-opaque:{hit["macro"]}"
            rows.append((path, number, "R", item, reason))
    return rows


# ---------------------------------------------------------------------------
# Declaration renames + import rewriting on facts
# ---------------------------------------------------------------------------


def apply_item_renames(graph, mirrors, markers, methods_only=False):
    """Locate mirrored declarations (+ same-file impl headers).

    Returns (applied, kinds, splices): applied is [(old_file,
    line, item, probe, kind)], kinds maps bare items to
    declaration kinds, splices maps files to [(offset, old,
    new)]. Nothing is written here; `apply_splices` writes once
    per file (back to front) so pristine offsets stay valid.
    With methods_only, bare items are skipped (run B).
    """
    applied = []
    kinds = {}
    splices = {}
    for index, (old_file, item) in enumerate(mirrors):
        key = (old_file, item)
        if key not in markers:
            raise Refusal("marker-missing", f"{old_file} {item}")
        entry = graph.facts[old_file]
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            hits = [
                (method["line"], method["name_off"])
                for block in entry.get("impls", [])
                if block.get("self_base") == scope
                for method in block.get("methods", [])
                if method.get("name") == name
            ]
            if len(hits) != 1:
                raise Refusal(
                    "declaration-ambiguous" if hits else "declaration-missing",
                    f"{scope}::{name} has {len(hits)} method declarations",
                )
            line, name_off = hits[0]
            if any(
                block.get("self_base") == scope
                and block.get("trait_text") is not None
                and any(
                    method.get("name") == name
                    and method.get("line") == line
                    for method in block.get("methods", [])
                )
                for block in entry.get("impls", [])
            ):
                raise Refusal(
                    "probe-trait-method-mirror", f"{old_file}:{line} {item}"
                )
            if name_off is None:
                raise Refusal("probe-splice-unverifiable", f"{old_file} {item}")
            new = probe_name(name, index)
            splices.setdefault(old_file, []).append((name_off, name, new))
            found = [(line, "method")]
        else:
            if methods_only:
                continue
            at_marker = [
                decl
                for decl in entry.get("decls", [])
                if decl.get("name") == item
                and decl.get("anon") is None
                and decl.get("line") == markers[key]
            ]
            if len(at_marker) != 1:
                raise Refusal(
                    "declaration-ambiguous" if at_marker else "declaration-missing",
                    f"{item} has {len(at_marker)} marker declarations",
                )
            decl = at_marker[0]
            line = decl["line"]
            if decl.get("name_off") is None:
                raise Refusal("probe-splice-unverifiable", f"{old_file} {item}")
            new = probe_name(item, index)
            splices.setdefault(old_file, []).append((decl["name_off"], item, new))
            found = [(line, decl["kind"])]
            kinds[item] = decl["kind"]
            if decl["kind"] in ("enum", "struct", "union"):
                for block in entry.get("impls", []):
                    if block.get("self_base") != item:
                        continue
                    if block.get("base_off") is None:
                        raise Refusal(
                            "probe-splice-unverifiable",
                            f"{old_file}:{block.get('line')} impl {item}",
                        )
                    splices[old_file].append((block["base_off"], item, new))
                    found.append((block.get("line", line), "impl-header"))
        if markers[key] != found[0][0]:
            raise Refusal(
                "marker-drift",
                f"{item}: marker {old_file}:{markers[key]} vs "
                f"located {old_file}:{found[0][0]}",
            )
        applied.append((old_file, found[0][0], item, new, found[0][1]))
    return applied, kinds, splices


def apply_splices(probe, splices):
    """Write collected splices, back to front per file.

    Every splice verifies its expected text at write time
    (`probe-splice-mismatch`); files are read fresh, so callers
    collect the whole plan before anything is written.
    """
    for path in sorted(splices):
        full = os.path.join(probe, path)
        try:
            with open(full, "rb") as handle:
                lines = handle.read().splitlines(keepends=True)
        except OSError:
            raise Refusal("rename-file-missing", full)
        starts = line_starts(b"".join(lines))
        for offset, old, new in sorted(splices[path], reverse=True):
            splice_span(lines, starts, offset, old, new, path)
        atomic_write_lines(full, lines)


def classify_impl_candidates(files, graph, mirrors, kinds, applied, splices):
    """Verify or plan every impl header naming a renamed type.

    Returns [(file, line, item, verdict)] with verdict in
    {same-file, twin, true-impl}; true-impl headers join the
    splice plan. Same-file headers must already be planned (the
    rename step plans them); a missing plan refuses instead of a
    post-write text check. Probe-name leaks are subsumed by
    splice verification (every splice checks its expected text).
    """
    probe_of = {
        item: new for _, _, item, new, _ in applied if "::" not in item
    }
    decl_file = {item: file for file, item in mirrors if "::" not in item}
    planned = {
        (path, offset)
        for path, rows in splices.items()
        for offset, _, _ in rows
    }
    verdicts = []
    for path in files:
        entry = graph.facts[path]
        if not entry.get("parsed") or not entry.get("impls"):
            continue
        for block in entry.get("impls", []):
            base = block.get("self_base")
            if base not in probe_of:
                continue
            item, new = base, probe_of[base]
            if kinds.get(item) not in ("enum", "struct", "union"):
                continue
            if block.get("base_off") is None:
                raise Refusal(
                    "probe-splice-unverifiable",
                    f"{path}:{block.get('line')} impl {item}",
                )
            offset = block["base_off"]
            header_line = block.get("line", 0)
            if path == decl_file[item]:
                if (path, offset) not in planned:
                    raise Refusal(
                        "probe-header-unrewritten",
                        f"{path}:{header_line} impl {item}",
                    )
                verdicts.append((path, header_line, item, "same-file"))
                continue
            scope = graph.inline_scope_at(path, header_line)
            same_scope = [
                decl
                for decl in entry.get("decls", [])
                if decl.get("name") == item
                and decl.get("kind") in ("enum", "struct", "union")
                and decl.get("anon") is None
                and list(decl.get("modules", [])) == scope
            ]
            if len(same_scope) == 1:
                verdicts.append((path, header_line, item, "twin"))
            elif same_scope:
                raise Refusal(
                    "probe-ambiguous-local-decl",
                    f"{path}:{header_line} impl {item}",
                )
            elif any(
                decl.get("name") == item
                and decl.get("kind") in ("enum", "struct", "union")
                and decl.get("anon") is None
                for decl in entry.get("decls", [])
            ):
                raise Refusal(
                    "probe-shadowed-impl-candidate",
                    f"{path}:{header_line} impl {item}",
                )
            else:
                splices.setdefault(path, []).append((offset, item, new))
                verdicts.append((path, header_line, item, "true-impl"))
    return verdicts


def rewrite_resolving_imports(files, graph, lib_crate, dep_edges, markers, probe_of,
                              splices, item_of, skip_lines=()):
    """Plan import rewrites resolving to mirrored items.

    Returns ([(file, line, item)] recorded for U rows, [(file,
    line, item)] refused with use-scope-unmodeled R rows) and
    extends the splice plan. Only exact marker matches are
    rewritten; globs, foreign paths and twins are left untouched.
    Lines in skip_lines (R-flagged regions) keep their text.
    Imports outside file-top scope are never rewritten (imports
    resolve by scope, which is refused, never guessed).
    """
    skip = set(skip_lines)
    recorded = []
    refused = []
    for path in files:
        if not graph.modules_of(path):
            continue
        starts = graph.starts[path]
        for use in graph.uses_of(path):
            for um_entry in use.get("entries", []):
                segments = um_entry.get("segments", [])
                if not segments or um_entry.get("glob") or um_entry.get("leading_colon"):
                    continue
                if not any(ident in segments for ident in probe_of):
                    continue
                if not use_is_top_level(use):
                    if segments[-1] in item_of and (path, use["line"]) not in skip:
                        refused.append((path, use["line"], item_of[segments[-1]]))
                    continue
                unscoped = set()
                key = resolve_use_path(
                    graph, lib_crate, dep_edges, path, starts[use["line"] - 1],
                    segments, markers, unscoped_hits=unscoped,
                )
                if unscoped:
                    item = key[1] if key is not None else item_of.get(segments[-1])
                    if item is not None and (path, use["line"]) not in skip:
                        refused.append((path, use["line"], item))
                    continue
                if key is None:
                    continue
                _decl_file, item = key
                if "::" in item:
                    raise Refusal("probe-method-import", f"{path} {item}")
                target = segments[-1]
                offset = um_entry.get("seg_off")
                if offset is None:
                    raise Refusal(
                        "probe-splice-unverifiable",
                        f"{path} {'::'.join(segments)}",
                    )
                number = line_of(starts, offset)
                if (path, number) in skip:
                    continue
                splices.setdefault(path, []).append((offset, target, probe_of[item]))
                recorded.append((path, number, item))
    return recorded, refused


# ---------------------------------------------------------------------------
# Check runner (unchanged: rustc stays the resolution oracle)
# ---------------------------------------------------------------------------


def check_configs():
    """[(name, cargo_flags, {package: features})] for valid configs.

    `--all-features` is invalid on this tree (small-ring breaks a
    ring-size assert), so coverage follows CI's valid workspace
    configs plus per-package combos for the remaining
    mention-gating features (cross-package `--features` with
    `--workspace` is left to cargo's judgment nowhere).
    """
    return [
        ("default", ["--workspace", "--all-targets"],
         {"p11scope": {"wide-detailed-2112"}}),
        (
            "stub",
            [
                "--workspace", "--all-targets",
                "--no-default-features", "--features",
                "stub-object-attributes",
            ],
            {"p11scope": {"stub-object-attributes"}},
        ),
        (
            "combo-root",
            [
                "-p", "p11scope", "--all-targets", "--features",
                ",".join(
                    [
                        "h6-reexec-diagnostic",
                        "skip-attribution",
                        "unsafe-unvalidated-metadata",
                    ]
                ),
            ],
            {
                "p11scope": {
                    "wide-detailed-2112",
                    "h6-reexec-diagnostic",
                    "skip-attribution",
                    "unsafe-unvalidated-metadata",
                }
            },
        ),
        (
            "combo-manifest",
            ["-p", "p11scope-manifest", "--all-targets", "--features", "identify"],
            {"p11scope-manifest": {"identify"}},
        ),
    ]


def run_check(probe, flags, cargo, timeout_s=None):
    """Run one probe check; yield (code, message, rendered, spans).

    Spans are [(file, start_line, end_line)] for primary spans.
    Waits as long as the build queue needs (no timeout by
    default). Refuses on infrastructure failure.
    """
    cmd = cargo + ["check", "--locked", "--message-format=json"]
    cmd.extend(flags)
    env = dict(os.environ)
    env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " --cap-lints=warn").strip()
    # One shared target dir per inventory: sequential checks reuse
    # dependency fingerprints (features/source differ per check, so
    # cargo still rebuilds exactly what changed).
    env["CARGO_TARGET_DIR"] = os.path.join(
        os.path.dirname(os.path.realpath(probe)), "target"
    )
    try:
        proc = subprocess.run(
            cmd,
            cwd=probe,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
            text=True,
        )
    except subprocess.TimeoutExpired:
        raise Refusal("probe-check-timeout", " ".join(cmd[-3:]))
    if proc.returncode not in (0, 101):
        raise Refusal(
            "probe-check-infra", f"exit {proc.returncode} (expected 0 or 101)"
        )
    errors = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            envelope = json.loads(line)
        except ValueError:
            continue
        if envelope.get("reason") != "compiler-message":
            continue
        message = envelope.get("message", {})
        if message.get("level") != "error":
            continue
        code = (message.get("code") or {}).get("code")
        text = message.get("message") or ""
        rendered = message.get("rendered") or ""
        spans = []
        for span in message.get("spans", []) or []:
            if not span.get("is_primary"):
                continue
            name = span.get("file_name", "")
            if not name.endswith(".rs"):
                continue
            spans.append(
                (name, span.get("line_start", 0), span.get("line_end", 0))
            )
        errors.append((code, text, rendered, spans))
    return errors


def collect_run(probe, cargo, configs, tag="run"):
    """[(config, code, message, rendered, spans)] over configs."""
    errors = []
    for name, flags, _features in configs:
        start = time.monotonic()
        print(
            f"probe: check start {tag}/{name}", file=sys.stderr, flush=True
        )
        for code, message, rendered, spans in run_check(probe, flags, cargo):
            errors.append((name, code, message, rendered, spans))
        print(
            f"probe: check done {tag}/{name} in {_elapsed(start)}",
            file=sys.stderr,
        )
    return errors


# ---------------------------------------------------------------------------
# Error attribution
# ---------------------------------------------------------------------------

# Resolution failures: the mentioned ident failed to resolve, so it
# names the renamed item (a shadowed local would have resolved).
# E0422: struct/variant/union constructors. E0408: unresolved
# consts in or-patterns (rustc reports a binding failure).
BARE_U_CODES = {"E0408", "E0412", "E0422", "E0425", "E0433"}

E0599_PAIR_RE = re.compile(
    r"named `(" + IDENT + r")` found for [^`]*?`([^`]+)`"
)


def strip_type_wrappers(shown):
    """Receiver display -> nominal type name (`&mut Box<T>` -> `T`)."""
    text = shown.strip()
    while True:
        stripped = text
        stripped = re.sub(r"^&\s*(?:mut\s+)?", "", stripped)
        match = re.match(
            r"^(?:Box|Rc|Arc|RefCell|Cell|Mutex|RwLock|Pin)\s*<\s*(.*)\s*>$",
            stripped,
        )
        if match:
            stripped = match.group(1)
        stripped = re.sub(r"\s*<.*>$", "", stripped)
        stripped = stripped.strip()
        if stripped == text:
            return stripped.split("::")[-1].strip()
        text = stripped


def e0599_pair(message):
    """(method, type) from an E0599 message, or None."""
    match = E0599_PAIR_RE.search(message)
    if not match:
        return None
    return match.group(1), strip_type_wrappers(match.group(2))


def span_text_lines(probe, file_name, start, end):
    """Source lines covered by a span (probe tree)."""
    if os.path.isabs(file_name):
        full = file_name
    else:
        full = os.path.join(probe, file_name)
    try:
        with open(full) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    return lines[start - 1 : end]


# ---------------------------------------------------------------------------
# Error attribution (unchanged) + row validation
# ---------------------------------------------------------------------------


def suppress_span(path, start, end, item):
    """(path, line, item) triples covering a refused use span.

    rustc reports E0432 at the failing import segment, which for
    a wrapped `use` sits lines below the `use` keyword; tolerance
    must span the whole use, not just its first line.
    """
    return [(path, line, item) for line in range(start, end + 1)]


def parse_suppress_token(token):
    """Parse a --suppress token into (path, line, item) triples.

    Tokens are path:line:item or path:start-end:item; ranges
    cover wrapped imports (see suppress_span).
    """
    path, _, rest = token.partition(":")
    number, _, item = rest.partition(":")
    if "-" in number:
        start, _, end = number.partition("-")
        return suppress_span(path, int(start), int(end), item)
    return suppress_span(path, int(number), int(number), item)


def attribute_errors(probe, errors, mirrors, markers, methods_only, tracked, suppress_lines):
    """Partition errors into U rows, R rows, and ignored cascades.

    Returns (u_rows, r_rows). Refuses on rewritten-import
    breakage, probe-name leaks, unrewritten imports, E0599 shape
    drift, genuinely-foreign scope mismatches, and
    foreign/generated spans. E0599 receivers that are exactly a
    renamed scope's probe name (aliased or glob imports keep
    resolving it) attribute to that scope. Errors at suppressed
    (use-scope-refused) lines are tolerated: those sites already
    carry R rows, so their breakage is expected, never proof.
    """
    bare_of = {}
    for _old_file, item in mirrors:
        if "::" not in item:
            bare_of[item] = item
    method_of = {}
    for _old_file, item in mirrors:
        if "::" in item:
            _scope, name = item.rsplit("::", 1)
            method_of[name] = item
    scope_of = {}
    for _old_file, item in mirrors:
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            scope_of[name] = scope
    # Probe names of bare items (same enumerate order as the
    # renames): aliased or glob imports keep resolving the renamed
    # type, so run-A E0599s may show probe receivers; stripping
    # them attributes the real call sites instead of refusing.
    probe_scopes = {}
    for index, (_old_file, item) in enumerate(mirrors):
        if "::" not in item:
            probe_scopes[probe_name(item, index)] = item
    u_rows, r_rows = [], []
    for _config, code, message, rendered, spans in errors:
        # Suggestions ("did you mean `Old__probe..`?") on legit
        # broken mentions are expected (glob users, qualified
        # paths): only a probe name inside a FAILED IMPORT proves
        # a botched rewrite.
        if code == "E0599":
            pair = e0599_pair(message)
            mentioned = {name for name in method_of if re.search(r"\b" + name + r"\b", message)}
            if pair is None:
                if mentioned:
                    raise Refusal(
                        "probe-e0599-shape", f"{message[:120]}"
                    )
                continue
            method, receiver = pair
            if method not in method_of:
                continue
            receiver = probe_scopes.get(receiver, receiver)
            if receiver != scope_of[method]:
                raise Refusal(
                    "probe-e0599-scope-mismatch",
                    f"{method} on {receiver} (want {scope_of[method]})",
                )
            item = method_of[method]
            for file_name, start, end in spans:
                rel = normalize_span(probe, file_name, tracked)
                covered = span_text_lines(probe, file_name, start, end)
                number = start
                for offset, line in enumerate(covered):
                    if re.search(r"\b" + re.escape(method) + r"\b", line):
                        number = start + offset
                        break
                u_rows.append((rel, number, "U", item))
            continue
        if code == "E0432":
            if "__probe" in message or "__probe" in rendered:
                where = (
                    f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                )
                raise Refusal(
                    "probe-rewrite-broke-import",
                    f"{where} {message[:100]}",
                )
            mentioned = {
                ident
                for ident in bare_of
                if re.search(r"\b" + re.escape(ident) + r"\b", message)
            }
            if mentioned:
                where = (
                    f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                )
                if spans and all(
                    (
                        normalize_span(probe, spans[0][0], tracked),
                        spans[0][1],
                        ident,
                    )
                    in suppress_lines
                    for ident in mentioned
                ):
                    continue
                raise Refusal(
                    "probe-unrewritten-import",
                    f"{sorted(mentioned)} {where} {message[:100]}",
                )
            continue
        if code in BARE_U_CODES:
            if methods_only:
                for file_name, start, end in spans:
                    rel = normalize_span(probe, file_name, tracked)
                    covered = span_text_lines(probe, file_name, start, end)
                    for offset, line in enumerate(covered):
                        for ident in bare_of:
                            if re.search(r"\b" + re.escape(ident) + r"\b", line):
                                if (rel, start + offset, ident) in suppress_lines:
                                    continue
                                r_rows.append(
                                    (
                                        rel, start + offset, "R", ident,
                                        "method-run-bare-mention",
                                    )
                                )
                continue
            for file_name, start, end in spans:
                rel = normalize_span(probe, file_name, tracked)
                covered = span_text_lines(probe, file_name, start, end)
                for offset, line in enumerate(covered):
                    for ident in sorted(
                        {
                            found
                            for found in bare_of
                            if re.search(
                                r"\b" + re.escape(found) + r"\b", line
                            )
                        }
                    ):
                        if (rel, start + offset, ident) in suppress_lines:
                            continue
                        u_rows.append((rel, start + offset, "U", ident))
            continue
        # Any other code at a line mentioning a mirrored ident is an
        # unhandled shape: refuse loudly per site (typed R row).
        for file_name, start, end in spans:
            covered = span_text_lines(probe, file_name, start, end)
            hits = set()
            for line in covered:
                for ident in list(bare_of) + list(method_of):
                    if re.search(r"\b" + re.escape(ident) + r"\b", line):
                        hits.add(ident)
            if hits:
                rel = normalize_span(probe, file_name, tracked)
                for offset, line in enumerate(covered):
                    for ident in sorted(hits):
                        if re.search(r"\b" + re.escape(ident) + r"\b", line):
                            item = bare_of.get(ident) or method_of.get(ident)
                            r_rows.append(
                                (
                                    rel, start + offset, "R", item,
                                    f"ambiguous-error:{code}",
                                )
                            )
    return u_rows, r_rows


def normalize_span(probe, file_name, tracked):
    """Repo-relative path for a span; refuses foreign/generated."""
    probe = os.path.realpath(probe)
    if os.path.isabs(file_name):
        try:
            rel = os.path.relpath(os.path.realpath(file_name), probe)
        except ValueError:
            raise Refusal("probe-foreign-span", file_name[:100])
        if rel.startswith(".."):
            raise Refusal("probe-foreign-span", file_name[:100])
    else:
        rel = os.path.normpath(file_name)
    if rel == "target" or rel.startswith("target" + os.sep):
        raise Refusal("probe-generated-span", rel[:100])
    if rel not in tracked:
        raise Refusal("probe-untracked-span", rel[:100])
    return rel


def check_invariants(mirrors, markers):
    """Refuse duplicate idents and marker-less mirrors."""
    seen = {}
    for old_file, item in mirrors:
        ident = item.rsplit("::", 1)[-1]
        if ident in seen:
            raise Refusal(
                "probe-ident-collision",
                f"{ident}: {seen[ident]} vs {(old_file, item)}",
            )
        seen[ident] = (old_file, item)
        if (old_file, item) not in markers:
            raise Refusal("marker-missing", f"{old_file} {item}")
    bare = [item for _, item in mirrors if "::" not in item]
    methods = [item for _, item in mirrors if "::" in item]
    return bare, methods


def rooted(root, path):
    return path if os.path.isabs(path) else os.path.join(root, path)


def validate_row_items(rows, items):
    """Every row's item is exactly a mirrored item (never bare)."""
    for row in rows:
        if row[3] not in items:
            raise Refusal("probe-row-item-invalid", f"{row[0]}:{row[1]} {row[3]}")


def assert_no_u_r_collisions(rows):
    """U and R rows never share a (path, line, item) key."""
    u_keys = set()
    r_keys = set()
    for row in rows:
        key = (row[0], row[1], row[3])
        if row[2] == "U":
            u_keys.add(key)
        else:
            r_keys.add(key)
    both = sorted(u_keys & r_keys)
    if both:
        raise Refusal("probe-u-r-collision", f"{both[:3]}")


def cmd_inventory(args):
    root = os.path.realpath(args.root)
    mirrors = parse_mirrors(rooted(root, args.mirrors))
    markers = parse_markers(rooted(root, args.callers))
    bare, methods = check_invariants(mirrors, markers)
    items = {item for _, item in mirrors}
    item_of = {item.rsplit("::", 1)[-1]: item for _, item in mirrors}
    cargo = cargo_prefix(args.p11_lock)
    metadata = cargo_metadata(root, cargo)
    roots = workspace_roots(metadata, root)
    dep_edges = target_dep_edges(metadata)
    prefixes = package_prefixes(metadata, root)
    configs = check_configs()
    lib_crate = None
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            if "lib" in target.get("kind", []) and os.path.realpath(
                target["src_path"]
            ) == os.path.join(root, "src", "lib.rs"):
                lib_crate = target["name"]
    if lib_crate is None:
        raise Refusal("probe-no-lib", root)
    print(
        f"probe: {len(mirrors)} mirrors ({len(bare)} bare, "
        f"{len(methods)} methods), {len(roots)} roots, lib {lib_crate}",
        file=sys.stderr,
    )
    files = tracked_rs_files(root)
    tracked = set(files)
    arch, os_name, env = rustc_host_target()
    customs = rustflags_cfgs()
    work = args.work or tempfile.mkdtemp(prefix="records-probe-")
    os.makedirs(work, exist_ok=True)
    print(f"probe: workdir {work}", file=sys.stderr)
    dry_run = getattr(args, "dry_run", False)
    exclusions_out = getattr(args, "exclusions_out", None)
    inv_start = time.monotonic()
    try:
        if not dry_run:
            # --- Precheck: the pristine tree must be error-free, so every
            # probe error below is rename-caused (never pre-existing).
            pre_start = time.monotonic()
            probe_pre = make_probe_tree(root, work, "pre")
            pre_errors = collect_run(probe_pre, cargo, configs, "pre")
            if pre_errors:
                for config, code, message, _rendered, spans in pre_errors[:10]:
                    where = (
                        f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                    )
                    print(
                        f"probe: pre-error [{config}] {code} {where} "
                        f"{message[:160]}",
                        file=sys.stderr,
                    )
                raise Refusal(
                    "probe-tree-not-clean",
                    f"{len(pre_errors)} pre-errors (see log)",
                )
            print("probe: precheck clean", file=sys.stderr)
            print(
                f"probe: precheck phase took {_elapsed(pre_start)}",
                file=sys.stderr,
            )
            customs |= build_script_cfgs(work, "p11scope")
        else:
            print("probe: dry run (no cargo checks)", file=sys.stderr)
        atoms = CfgAtoms(
            arch, os_name, env,
            [features for _name, _flags, features in configs], customs,
        )
        payload = dump_facts(root, files, mirrors, cargo, work)
        with open(os.path.join(work, "facts.json"), "w") as handle:
            json.dump(payload, handle, sort_keys=True)
        facts = load_facts(payload, files, mirrors)
        check_unclassified(facts, strict=False)
        check_cfg_audits(facts)
        graph = ModuleGraph(root, files, facts, roots, atoms, prefixes)
        reachable = sum(1 for path in files if graph.modules_of(path))
        print(
            f"probe: {reachable}/{len(files)} files reachable",
            file=sys.stderr,
        )
        # Refusal scans first: import rewriting skips R-flagged
        # lines (off/doctest/macro), keeping U and R disjoint.
        scan_start = time.monotonic()
        r_scan = scan_refusals(files, graph, atoms, prefixes, item_of)
        skip_lines = {(path, number) for path, number, _, _, _ in r_scan}
        r_scan.extend(scan_uncompiled(files, graph, item_of, skip_lines))
        skip_lines = {(path, number) for path, number, _, _, _ in r_scan}
        for path in files:
            for row in facts[path].get("unclassified", []):
                if row.get("reason") != "concat-idents-call":
                    continue
                if (path, row.get("line")) in skip_lines:
                    continue
                if not graph.modules_of(path):
                    continue
                raise Refusal(
                    "probe-concat-idents",
                    f"{path}:{row.get('line')}: {row.get('detail', '')[:100]}",
                )
        print(
            f"probe: {len(r_scan)} refusal rows, "
            f"{len(skip_lines)} skipped lines",
            file=sys.stderr,
        )
        # Pattern consts (silent binding fallback) and separate
        # crates (cargo skips dependents of the broken lib) resolve
        # exactly instead of through the compiler.
        consts = mirrored_const_idents(graph, mirrors, markers)
        pattern_rows = scan_pattern_consts(
            files, graph, lib_crate, dep_edges, markers,
            consts, item_of, skip_lines,
        )
        sep_u, sep_r = attribute_separate_crates(
            files, graph, lib_crate, dep_edges, mirrors, markers,
            prefixes, item_of, skip_lines,
        )
        print(
            f"probe: {len(pattern_rows)} pattern rows, "
            f"{len(sep_u)} separate-U, {len(sep_r)} separate-R",
            file=sys.stderr,
        )
        audit_macro_impls(graph, files, set(bare), skip_lines)
        print(
            f"probe: scans phase took {_elapsed(scan_start)}",
            file=sys.stderr,
        )
        probe_of = {
            item: probe_name(item.rsplit("::", 1)[-1], index)
            for index, (_old_file, item) in enumerate(mirrors)
        }
        if dry_run:
            probe_dry = make_probe_tree(root, work, "dry")
            applied, kinds, splices = apply_item_renames(
                graph, mirrors, markers
            )
            verdicts = classify_impl_candidates(
                files, graph, mirrors, kinds, applied, splices
            )
            imports, refused = rewrite_resolving_imports(
                files, graph, lib_crate, dep_edges, markers,
                probe_of, splices, item_of, skip_lines=skip_lines,
            )
            apply_splices(probe_dry, splices)
            print(
                f"probe: dry {len(applied)} renames, "
                f"{len(verdicts)} impls, {len(imports)} imports, "
                f"{len(refused)} refused",
                file=sys.stderr,
            )
            validate_row_items(
                r_scan + pattern_rows + sep_u + sep_r
                + [
                    (path, number, "R", item, "use-scope-unmodeled")
                    for path, number, item in refused
                ],
                items,
            )
            print("probe: dry run clean", file=sys.stderr)
            return 0
        rows = []
        # --- Run A: rename everything, rewrite imports, attribute.
        run_a_start = time.monotonic()
        apply_a_start = time.monotonic()
        probe_a = make_probe_tree(root, work, "a")
        applied_a, kinds_a, splices_a = apply_item_renames(
            graph, mirrors, markers
        )
        verdicts_a = classify_impl_candidates(
            files, graph, mirrors, kinds_a, applied_a, splices_a
        )
        imports_a, refused_a = rewrite_resolving_imports(
            files, graph, lib_crate, dep_edges, markers, probe_of,
            splices_a, item_of, skip_lines=skip_lines,
        )
        apply_splices(probe_a, splices_a)
        print(
            f"probe: run A {len(applied_a)} renames, "
            f"{len(verdicts_a)} impls, {len(imports_a)} imports, "
            f"{len(refused_a)} refused",
            file=sys.stderr,
        )
        use_scope_rows = [
            (path, number, "R", item, "use-scope-unmodeled")
            for path, number, item in refused_a
        ]
        # Refused use rows carry the use keyword line; tolerance
        # spans the whole use (E0432 lands at the failing segment).
        # Rows without a use at their line keep a single line.
        use_end = {}
        for path in files:
            for use in graph.uses_of(path):
                use_end.setdefault(
                    (path, use["line"]), use.get("end_line", use["line"])
                )
        suppress = set()
        for path, number, _tag, item, _reason in use_scope_rows:
            end = use_end.get((path, number), number)
            suppress.update(suppress_span(path, number, end, item))
        for row in pattern_rows + sep_r:
            if len(row) == 5 and row[4] == "use-scope-unmodeled":
                end = use_end.get((row[0], row[1]), row[1])
                suppress.update(suppress_span(row[0], row[1], end, row[3]))
        print(
            f"probe: run A apply took {_elapsed(apply_a_start)}",
            file=sys.stderr,
        )
        errors_a = collect_run(probe_a, cargo, configs, "a")
        print(f"probe: run A {len(errors_a)} errors", file=sys.stderr)
        attr_a_start = time.monotonic()
        u_a, r_a = attribute_errors(
            probe_a, errors_a, mirrors, markers, False, tracked, suppress
        )
        print(
            f"probe: run A attribute took {_elapsed(attr_a_start)}",
            file=sys.stderr,
        )
        # Import sites are switch entries (they name the item).
        for path, number, item in imports_a:
            u_a.append((path, number, "U", item))
        methods_a = {row for row in u_a if row[2] == "U" and "::" in row[3]}
        # --- Run B: methods only; completes + cross-checks methods.
        print(
            f"probe: run A phase took {_elapsed(run_a_start)}",
            file=sys.stderr,
        )
        run_b_start = time.monotonic()
        apply_b_start = time.monotonic()
        probe_b = make_probe_tree(root, work, "b")
        applied_b, kinds_b, splices_b = apply_item_renames(
            graph, mirrors, markers, methods_only=True
        )
        verdicts_b = classify_impl_candidates(
            files, graph, mirrors, kinds_b, applied_b, splices_b
        )
        apply_splices(probe_b, splices_b)
        print(
            f"probe: run B {len(applied_b)} renames, "
            f"{len(verdicts_b)} impls",
            file=sys.stderr,
        )
        print(
            f"probe: run B apply took {_elapsed(apply_b_start)}",
            file=sys.stderr,
        )
        errors_b = collect_run(probe_b, cargo, configs, "b")
        print(f"probe: run B {len(errors_b)} errors", file=sys.stderr)
        attr_b_start = time.monotonic()
        u_b, r_b = attribute_errors(
            probe_b, errors_b, mirrors, markers, True, tracked, suppress
        )
        print(
            f"probe: run B attribute took {_elapsed(attr_b_start)}",
            file=sys.stderr,
        )
        # Cross-checks. Direct run-A methods (intact-type
        # receivers; renamed-type receivers suppress) equal run-B
        # methods on unmirrored scopes. Alias/glob-mediated run-A
        # methods show stripped probe receivers on mirrored scopes
        # and must each reappear in run B (same site, independent
        # resolution path); the rest of run B on mirrored scopes
        # is genuinely suppressed and ships excluded instead.
        bare_names = {item for item in bare}
        expect_b = {
            row
            for row in u_b
            if row[2] == "U" and row[3].rsplit("::", 1)[0] not in bare_names
        }
        direct_a = {
            row
            for row in methods_a
            if row[3].rsplit("::", 1)[0] not in bare_names
        }
        if direct_a != expect_b:
            only_a = sorted(direct_a - expect_b)[:5]
            only_b = sorted(expect_b - direct_a)[:5]
            raise Refusal(
                "probe-inconsistent",
                f"A-only {only_a} B-only {only_b}",
            )
        mediated_a = {
            row
            for row in methods_a
            if row[3].rsplit("::", 1)[0] in bare_names
        }
        methods_b = {row for row in u_b if row[2] == "U"}
        missing = sorted(mediated_a - methods_b)[:5]
        if missing:
            raise Refusal("probe-suppression-violated", f"{missing}")
        print(
            f"probe: {len(mediated_a)} alias-mediated run-A methods "
            "reverified in run B",
            file=sys.stderr,
        )
        excluded = sorted(
            {
                row
                for row in u_b
                if row[2] == "U"
                and row[3].rsplit("::", 1)[0] in bare_names
                and row not in mediated_a
            }
        )
        if exclusions_out:
            with open(exclusions_out, "w") as handle:
                for path, number, _tag, item in excluded:
                    handle.write(
                        f"{path}:{number}:{item}:suppressed-in-run-a\n"
                    )
        print(
            f"probe: {len(excluded)} method rows excluded from A/B "
            "(suppressed-in-run-a)",
            file=sys.stderr,
        )
        u_shadow = {
            (path, number, item)
            for path, number, tag, item in u_a + u_b
            if tag == "U"
        }
        u_shadow |= {
            (path, number, item)
            for path, number, tag, item in pattern_rows
            if tag == "U"
        }
        u_shadow |= {(path, number, item) for path, number, _tag, item in sep_u}
        macro_rows = macro_opaque_rows(
            graph, files, item_of, consts, lib_crate, dep_edges,
            markers, skip_lines, u_shadow,
        )
        rows.extend(u_a)
        rows.extend(row for row in u_b if row[2] == "U")
        rows.extend(r_a)
        rows.extend(r_b)
        rows.extend(r_scan)
        rows.extend(pattern_rows)
        rows.extend(sep_u)
        rows.extend(sep_r)
        rows.extend(use_scope_rows)
        rows.extend(macro_rows)
        validate_row_items(rows, items)
        assert_no_u_r_collisions(rows)
        for row in sorted(set(rows)):
            if len(row) == 4:
                print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
            else:
                print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
        print(
            f"probe: emitted {len(set(rows))} rows "
            f"({sum(1 for r in rows if r[2] == 'R')} refusals, "
            f"{len(macro_rows)} macro-opaque)",
            file=sys.stderr,
        )
        print(
            f"probe: run B phase took {_elapsed(run_b_start)}",
            file=sys.stderr,
        )
        print(
            f"probe: inventory total {_elapsed(inv_start)}",
            file=sys.stderr,
        )
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_facts(args):
    """Dump facts JSON for a tree to stdout (dev/audit tool)."""
    root = os.path.realpath(args.root)
    mirrors = parse_mirrors(rooted(root, args.mirrors))
    markers = parse_markers(rooted(root, args.callers))
    check_invariants(mirrors, markers)
    cargo = cargo_prefix(args.p11_lock)
    files = tracked_rs_files(root)
    work = args.work or tempfile.mkdtemp(prefix="records-facts-")
    os.makedirs(work, exist_ok=True)
    try:
        payload = dump_facts(root, files, mirrors, cargo, work)
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    print(json.dumps(payload, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# Fixture subcommands (fast, no cargo): machinery unit tests
# ---------------------------------------------------------------------------


def fixture_roots(files, lib_crate):
    """[(crate, kind, rel)] by path convention (fixtures only)."""
    roots = []
    for path in files:
        base = os.path.basename(path)
        stem = base[:-3] if base.endswith(".rs") else base
        if path == "src/lib.rs" or path == "src/main.rs" or path.endswith("/src/lib.rs"):
            if base == "lib.rs":
                if path == "src/lib.rs":
                    roots.append((lib_crate, "lib", path))
                else:
                    roots.append((stem + "_crate", "lib", path))
            else:
                roots.append((stem, "bin", path))
        elif path.startswith("tests/") and path.count("/") == 1 and base.endswith(".rs"):
            roots.append((stem, "test", path))
        elif path.startswith("examples/") and base.endswith(".rs"):
            roots.append((stem, "example", path))
        elif path.startswith("src/bin/") and base.endswith(".rs"):
            roots.append((stem, "bin", path))
    return sorted(set(roots))


def fixture_atoms(lib_crate="p11scope"):
    """Single-config atoms for fixtures (no features anywhere)."""
    return CfgAtoms("x86_64", "linux", "gnu", [{lib_crate: set()}], set())


def fixture_prefixes(lib_crate="p11scope"):
    """Every fixture file belongs to one package."""
    return [(lib_crate, "")]


def load_fixture_facts(args, files, mirrors):
    """Validated facts from the --facts JSON document."""
    if not args.facts:
        raise Refusal("probe-no-facts", "fixture subcommands need --facts")
    with open(args.facts) as handle:
        payload = json.load(handle)
    return load_facts(payload, files, mirrors)


def _fixture_graph(args):
    files = walk_rs_files(args.root)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    markers = parse_markers(rooted(args.root, args.callers))
    check_invariants(mirrors, markers)
    atoms = fixture_atoms(args.lib_crate)
    prefixes = fixture_prefixes(args.lib_crate)
    roots = fixture_roots(files, args.lib_crate)
    facts = load_fixture_facts(args, files, mirrors)
    check_unclassified(facts)
    check_cfg_audits(facts)
    graph = ModuleGraph(args.root, files, facts, roots, atoms, prefixes)
    dep_edges = {crate: {args.lib_crate} for crate, _, _ in roots}
    return files, mirrors, markers, graph, dep_edges, prefixes


def cmd_apply(args):
    """Renames + impl verdicts + import records on a fixture copy."""
    import shutil as _shutil

    work = tempfile.mkdtemp(prefix="probe-apply-")
    try:
        _shutil.copytree(args.root, os.path.join(work, "t"))
        probe = os.path.join(work, "t")
        mirrors = parse_mirrors(rooted(args.root, args.mirrors))
        markers = parse_markers(rooted(args.root, args.callers))
        check_invariants(mirrors, markers)
        files = walk_rs_files(probe)
        facts = load_fixture_facts(args, walk_rs_files(args.root), mirrors)
        check_unclassified(facts)
        check_cfg_audits(facts)
        atoms = fixture_atoms(args.lib_crate)
        probe_of = {
            item: probe_name(item.rsplit("::", 1)[-1], index)
            for index, (_old_file, item) in enumerate(mirrors)
        }
        # Facts are root-relative; the copy shares names.
        graph = ModuleGraph(
            probe, files, facts, fixture_roots(files, args.lib_crate),
            atoms, fixture_prefixes(args.lib_crate),
        )
        if args.methods_only:
            applied, kinds, splices = apply_item_renames(
                graph, mirrors, markers, methods_only=True
            )
        else:
            applied, kinds, splices = apply_item_renames(
                graph, mirrors, markers
            )
        for old_file, line, item, new, _ in applied:
            print(f"renamed {old_file}:{line} {item} -> {new}")
        verdicts = classify_impl_candidates(
            files, graph, mirrors, kinds, applied, splices
        )
        for path, line, item, verdict in sorted(verdicts):
            print(f"impl {path}:{line} {item} {verdict}")
        if not args.methods_only:
            roots = fixture_roots(walk_rs_files(args.root), args.lib_crate)
            graph = ModuleGraph(
                args.root, walk_rs_files(args.root), facts, roots, atoms,
                fixture_prefixes(args.lib_crate),
            )
            dep_edges = {
                crate: {args.lib_crate} for crate, _, _ in roots
            }
            item_of = {item.rsplit("::", 1)[-1]: item for _, item in mirrors}
            records, refused = rewrite_resolving_imports(
                files, graph, args.lib_crate, dep_edges, markers, probe_of,
                splices, item_of,
            )
            for path, line, item in sorted(records):
                print(f"import {path}:{line} {item}")
            for path, line, item in sorted(refused):
                print(f"refused {path}:{line} {item}:use-scope-unmodeled")
        apply_splices(probe, splices)
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_parse(args):
    """Attribute canned rustc JSON errors; print rows or refuse."""
    with open(args.errors) as handle:
        payload = json.load(handle)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    markers = parse_markers(rooted(args.root, args.callers))
    errors = [
        ("fixture", code, message, rendered, [tuple(s) for s in spans])
        for code, message, rendered, spans in payload["errors"]
    ]
    tracked = set(walk_rs_files(args.root))
    suppress = set()
    if args.suppress:
        for token in args.suppress.split(","):
            suppress.update(parse_suppress_token(token))
    u_rows, r_rows = attribute_errors(
        args.root, errors, mirrors, markers, payload.get("methods_only", False), tracked,
        suppress,
    )
    for row in sorted(set(u_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    for row in sorted(set(r_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_scan(args):
    """R scans over a fixture tree; print R rows.

    Runs the complete refusal pipeline (scans, macro audit,
    macro-opaque rows) so fixtures pin every R reason. --shadow
    takes comma-separated path:line:item keys whose macro-opaque
    rows are dropped, pinning the U-shadow rule.
    """
    files, mirrors, markers, graph, dep_edges, prefixes = _fixture_graph(args)
    item_of = {item.rsplit("::", 1)[-1]: item for _, item in mirrors}
    bare = {item for _, item in mirrors if "::" not in item}
    atoms = fixture_atoms(args.lib_crate)
    rows = scan_refusals(files, graph, atoms, prefixes, item_of)
    skip = {(path, number) for path, number, _, _, _ in rows}
    rows.extend(scan_uncompiled(files, graph, item_of, skip))
    skip = {(path, number) for path, number, _, _, _ in rows}
    audit_macro_impls(graph, files, bare, skip)
    shadow = set()
    if args.shadow:
        for key in args.shadow.split(","):
            path, _, rest = key.partition(":")
            number, _, item = rest.partition(":")
            shadow.add((path, int(number), item))
    consts = mirrored_const_idents(graph, mirrors, markers)
    rows.extend(
        macro_opaque_rows(
            graph, files, item_of, consts, args.lib_crate, dep_edges,
            markers, skip, shadow,
        )
    )
    validate_row_items(rows, {item for _, item in mirrors})
    for row in sorted(set(rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_patterns(args):
    """Pattern-const rows over a fixture tree (U, plus R refusals)."""
    files, mirrors, markers, graph, dep_edges, _ = _fixture_graph(args)
    item_of = {item.rsplit("::", 1)[-1]: item for _, item in mirrors}
    consts = mirrored_const_idents(graph, mirrors, markers)
    rows = scan_pattern_consts(
        files, graph, args.lib_crate, dep_edges,
        markers, consts, item_of,
    )
    validate_row_items(rows, {item for _, item in mirrors})
    for row in sorted(set(rows)):
        if len(row) == 4:
            print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    for row in sorted(set(rows)):
        if len(row) == 5:
            print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_separate(args):
    """Separate-crate rows over a fixture tree."""
    files, mirrors, markers, graph, dep_edges, prefixes = _fixture_graph(args)
    item_of = {item.rsplit("::", 1)[-1]: item for _, item in mirrors}
    u_rows, r_rows = attribute_separate_crates(
        files, graph, args.lib_crate, dep_edges, mirrors,
        markers, prefixes, item_of,
    )
    validate_row_items(u_rows + r_rows, {item for _, item in mirrors})
    for row in sorted(set(u_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    for row in sorted(set(r_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_resolve(args):
    """Resolve use-path queries against a fixture tree."""
    with open(args.queries) as handle:
        queries = json.load(handle)
    files, _mirrors, markers, graph, dep_edges, _ = _fixture_graph(args)
    for entry in queries:
        path = entry["file"]
        if "pos" in entry:
            pos = entry["pos"]
        else:
            pos = graph.starts[path][entry["line"] - 1]
        unscoped = set()
        hit = resolve_use_path(
            graph, args.lib_crate, dep_edges, path, pos,
            entry["segments"], markers, unscoped_hits=unscoped,
        )
        if unscoped:
            print(f"{path} {'::'.join(entry['segments'])} -> REFUSED")
        elif hit is None:
            print(f"{path} {'::'.join(entry['segments'])} -> None")
        else:
            print(f"{path} {'::'.join(entry['segments'])} -> {hit[0]} {hit[1]}")
    return 0


def cmd_files(args):
    """Print tracked Rust files, one per line (pins `-z` handling)."""
    for path in tracked_rs_files(args.root):
        print(path)
    return 0


def cmd_roots(args):
    """Print metadata roots (golden-roots test input)."""
    cargo = cargo_prefix(args.p11_lock)
    metadata = cargo_metadata(args.root, cargo)
    for crate, kind, rel in workspace_roots(metadata, args.root):
        print(f"{crate} {kind} {rel}")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description="compiler-driven caller inventory")
    parser.add_argument("--root", default=None)
    parser.add_argument("--mirrors", default="src/records/MIRRORS.toml")
    parser.add_argument("--callers", default="src/records/CALLERS.md")
    parser.add_argument("--work", default=None)
    parser.add_argument("--keep-work", action="store_true")
    parser.add_argument("--p11-lock", default=None)
    parser.add_argument("--lib-crate", default="p11scope")
    parser.add_argument("--facts", default=None)
    sub = parser.add_subparsers(dest="command")
    inventory_p = sub.add_parser("inventory", help="full probe inventory to stdout")
    inventory_p.add_argument("--dry-run", action="store_true")
    inventory_p.add_argument("--exclusions-out", default=None)
    sub.add_parser("facts", help="dump parse facts JSON to stdout")
    apply_p = sub.add_parser("apply", help="renames + verdicts + imports")
    apply_p.add_argument("--methods-only", action="store_true")
    parse_p = sub.add_parser("parse", help="attribute canned rustc JSON errors")
    parse_p.add_argument("--errors", required=True)
    parse_p.add_argument("--suppress", default=None)
    scan_p = sub.add_parser("scan", help="refusal scans on a fixture tree")
    scan_p.add_argument("--shadow", default=None)
    sub.add_parser("patterns", help="pattern-const rows on a fixture tree")
    sub.add_parser("separate", help="separate-crate rows on a fixture tree")
    resolve_p = sub.add_parser("resolve", help="resolve use-path queries")
    resolve_p.add_argument("--queries", required=True)
    sub.add_parser("files", help="print tracked Rust files")
    sub.add_parser("roots", help="print metadata roots")
    args = parser.parse_args(argv)
    if args.root is None:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
        args.root = out.stdout.strip() or "."
    if args.p11_lock is None:
        found = shutil.which("p11-lock")
        args.p11_lock = found
    try:
        if args.command == "apply":
            return cmd_apply(args)
        if args.command == "parse":
            return cmd_parse(args)
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "patterns":
            return cmd_patterns(args)
        if args.command == "separate":
            return cmd_separate(args)
        if args.command == "resolve":
            return cmd_resolve(args)
        if args.command == "files":
            return cmd_files(args)
        if args.command == "roots":
            return cmd_roots(args)
        if args.command == "facts":
            return cmd_facts(args)
        return cmd_inventory(args)
    except Refusal as refusal:
        print(str(refusal), file=sys.stderr)
        return 2
    except BrokenPipeError:
        # A broken downstream pipe truncates the inventory: that is
        # a failure, never a success.
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
