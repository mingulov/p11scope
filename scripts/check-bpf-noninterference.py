#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Compare all bytes of the three default BPF objects from fresh snapshots.

Run an explicit --repeat-baseline diagnostic first, then compare distinct
baseline/candidate commits. Neither mode installs tools or uses target caches.
The baseline decision is reviewed separately. The candidate builds with the
release host compiler, the baseline with the reviewed one it selects itself
(its own guard refuses any other); both share the BPF tool environment.
A reviewed --allowed-change-record admits exactly the recorded diff
shape; the repeat diagnostic stays strict.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True
COORDINATOR_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(COORDINATOR_DIRECTORY))
from _loader import load_path

OBJECT_NAMES = ("p11scope-ebpf", "p11scope-ebpf-inventory", "p11scope-ebpf-inventory-callers")
ALLOWED_CHANGE_RECORD_VERSION = 1
ALLOWED_CHANGE_TEXT_LIMIT = 2000
ALLOWED_CHANGE_TRANSITIONS_LIMIT = 64
ALLOWED_CHANGE_SECTIONS_LIMIT = 512
ALLOWED_CHANGE_SECTION_NAME_LIMIT = 128
RELEASE_RUST = "1.101.0"
RELEASE_COMMIT = "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25"
# The compiler of the v0.6.0 tag, the baseline of the hosted comparison.
BASELINE_RELEASES = (("1.99.1", "58cf8f9c35b355199727627d07ae34a4e2846d67"),)
BPF_RUST = "nightly-2026-05-20"
BPF_LINKER = "0.10.4"
MAX_LOG_BYTES = 64 * 1024 * 1024
BTF_MAGIC = 0xEB9F
BTF_VERSION = 1


class CheckError(Exception):
    """A build or comparison has no trustworthy passing result."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_command(argv: list[str], cwd: Path, env: dict[str, str], evidence: Path,
                label: str, timeout: int = 120, stdout_path: Path | None = None) -> Path:
    """Retain output and stop the owned process group on timeout.

    Capture files have no byte cap. read_output limits text parsed later;
    failed stdout and retained stderr may grow until the process exits.
    """
    stdout_path = stdout_path or evidence / (label + ".stdout")
    stderr_path = evidence / (label + ".stderr")
    started = time.monotonic()
    status = None
    timed_out = False
    try:
        with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout,
                                       stderr=stderr, start_new_session=True)
            try:
                status = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    status = process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                # Always SIGKILL the group: SIGTERM-ignoring grandchildren
                # that outlive a dead leader must not survive to burn CPU
                # on shared/quiet hosts.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                status = process.wait(timeout=10)
    finally:
        with (evidence / "commands.jsonl").open("a", encoding="utf-8") as record:
            record.write(json.dumps({"argv": argv, "cwd": str(cwd), "status": status,
                                     "timeout_seconds": timeout, "capture_byte_limit": None,
                                     "read_output_byte_limit": MAX_LOG_BYTES,
                                     "timed_out": timed_out, "elapsed_seconds": round(time.monotonic() - started, 3),
                                     "stdout": str(stdout_path), "stderr": str(stderr_path)}) + "\n")
    if timed_out or status != 0:
        raise CheckError(f"{label} failed (status={status}, timed_out={timed_out}); see {stderr_path}")
    return stdout_path


def read_output(path: Path, *, preserve_newlines: bool = False) -> str:
    if path.stat().st_size > MAX_LOG_BYTES:
        raise CheckError(f"command output exceeds {MAX_LOG_BYTES} bytes: {path}")
    with path.open(encoding="utf-8", newline="" if preserve_newlines else None) as source:
        return source.read()


def rustup_version_banner(help_output: str) -> str:
    # Admit a numeric release and an optional hexadecimal commit/date suffix.
    # Do not strip a malformed first line or recover a later matching banner.
    if any(not character.isprintable() and character not in "\n\t" for character in help_output):
        raise CheckError("invalid rustup version banner: unexpected control character")
    banner = help_output.split("\n", 1)[0]
    if re.fullmatch(r"rustup [0-9]+\.[0-9]+\.[0-9]+(?: \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\))?", banner) is None:
        raise CheckError("invalid rustup version banner")
    return banner


def validate_path(environment: dict[str, str]) -> None:
    if any(not entry or not Path(entry).is_absolute()
           for entry in environment.get("PATH", "").split(os.pathsep)):
        raise CheckError("PATH must contain only nonempty absolute directory entries")


def clean_environment(scratch: Path) -> dict[str, str]:
    environment = dict(os.environ)
    validate_path(environment)
    for key in list(environment):
        if (key.startswith(("CARGO_", "RUST", "P11SCOPE_", "CC_", "CFLAGS_", "CXX_"))
                and key != "RUSTUP_HOME") or key in {
                    "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "HOST_CC", "TARGET_CC",
                    "HOST_CFLAGS", "TARGET_CFLAGS", "LLVM_PROFILE_FILE", "LLVM_PROFILE_FILE_NAME",
                }:
            del environment[key]
    cargo_home = scratch / "cargo-home"
    cargo_home.mkdir(mode=0o700)
    # Explicit paths override any inherited user configuration. The fresh
    # CARGO_HOME excludes global Cargo configuration and existing build caches.
    rustup_home = Path(environment.get("RUSTUP_HOME", str(Path.home() / ".rustup"))).resolve()
    roots = [scratch.parent / (side + "-scratch") for side in ("baseline", "candidate")]
    remaps = ([f"--remap-path-prefix={root}=/p11scope-build" for root in roots]
              + [f"--remap-path-prefix={root / 'source'}=/p11scope" for root in roots]
              + [f"--remap-path-prefix={root / 'cargo-home'}=/cargo" for root in roots]
              + [f"--remap-path-prefix={rustup_home}=/rustup",
                 f"--remap-path-prefix={scratch.parent / 'logical/source'}=/p11scope"])
    environment.update({
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(scratch / "target"),
        "CARGO_BUILD_BUILD_DIR": str(scratch / "build"),
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": "2",
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(remaps),
        "TMPDIR": str(scratch / "tmp"),
        "LC_ALL": "C",
    })
    return environment


def refuse_cargo_configuration(source: Path) -> None:
    for directory in (source / "crates/ebpf", source / "crates", source, *source.parents):
        for filename in ("config", "config.toml"):
            config = directory / ".cargo" / filename
            if os.path.lexists(config):
                raise CheckError(f"unreviewed Cargo configuration override: {config}")


@contextlib.contextmanager
def logical_source_alias(source: Path, logical: Path):
    """Expose one owned physical tree at a stable logical Cargo package path.

    The comparison owner supplies fresh real directories. Never replace a
    preexisting entry or unlink a replacement made while a command was running.
    """
    if (not source.is_absolute() or source.resolve(strict=True) != source
            or not source.is_dir() or not logical.is_absolute()
            or logical.parent.resolve(strict=True) != logical.parent):
        raise CheckError("logical source alias requires real absolute source and parent directories")
    if os.path.lexists(logical):
        raise CheckError("logical source alias must be absent")
    parent = logical.parent.stat()
    original = source.stat()
    logical.symlink_to(source, target_is_directory=True)
    created = logical.lstat()

    def owned_link():
        try:
            current_parent = logical.parent.stat()
            current = logical.lstat()
            if (logical.parent.resolve(strict=True) != logical.parent
                    or (current_parent.st_dev, current_parent.st_ino) != (parent.st_dev, parent.st_ino)
                    or (current.st_dev, current.st_ino, current.st_ctime_ns)
                    != (created.st_dev, created.st_ino, created.st_ctime_ns)
                    or not stat.S_ISLNK(current.st_mode) or os.readlink(logical) != str(source)):
                raise CheckError("logical source alias changed; refusing replacement cleanup")
        except OSError as error:
            raise CheckError(f"logical source alias changed: {error}") from error

    def verify():
        owned_link()
        current = source.stat()
        if (source.resolve(strict=True) != source or not stat.S_ISDIR(current.st_mode)
                or (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino)):
            raise CheckError("logical source alias physical directory changed")
        refuse_cargo_configuration(source)
        refuse_cargo_configuration(logical)

    try:
        verify()
        yield verify
        verify()
    finally:
        owned_link()
        logical.unlink()


def validate_host_metadata(metadata: str, release: str, commit: str) -> None:
    for prefix, expected in (("release: ", release), ("commit-hash: ", commit),
                             ("host: ", "x86_64-unknown-linux-gnu")):
        values = [line[len(prefix):] for line in metadata.splitlines() if line.startswith(prefix)]
        if values != [expected]:
            raise CheckError(f"host compiler metadata must identify rustc {release} ({commit}) on Linux x86-64")


def validate_snapshot_compiler(pin: str, guard: str, compiler: tuple[str, str]) -> None:
    release, commit = compiler
    if pin.strip() != release:
        raise CheckError(f"snapshot does not select the reviewed release Rust compiler {release}")
    for name, expected in (("RELEASE", release), ("COMMIT", commit)):
        values = re.findall(r'^pub const ' + name + r': &str = "([^"\n]+)";$', guard, re.MULTILINE)
        if values != [expected]:
            raise CheckError(f"snapshot compiler guard must pin rustc {release} ({commit})")


def tool_identity(cwd: Path, env: dict[str, str], evidence: Path, label: str, *,
                  host_compilers: tuple[tuple[str, str], ...] = ((RELEASE_RUST, RELEASE_COMMIT),)) -> dict:
    """Record only the tools and packages that supply this build recipe."""
    records = {}
    # Nightly cargo.sh and the nested build execute PATH cargo. Host commands
    # consume the selected Cargo path directly; retain both identities.
    for tool in ("cargo", "rustup", "clang-18", "bpf-linker", "bpftool", "llvm-readelf", "python3", "dpkg-query"):
        resolved = shutil.which(tool, path=env["PATH"])
        if resolved is None:
            raise CheckError(f"required tool is absent: {tool}")
        path = Path(resolved).resolve(strict=True)
        if not path.is_file():
            raise CheckError(f"tool is not a regular file: {path}")
        records[tool] = {"path": str(Path(resolved)), "realpath": str(path), "sha256": sha256(path)}
    for channel in (*[release for release, _ in host_compilers], BPF_RUST):
        for tool in ("cargo", "rustc"):
            output = run_command(["rustup", "which", "--toolchain", channel, tool], cwd, env,
                                 evidence, f"{label}-which-{channel}-{tool}")
            path = Path(read_output(output).strip())
            if not path.is_absolute() or not path.is_file():
                raise CheckError(f"rustup returned an invalid {channel} {tool} path")
            version = run_command([str(path), "-vV" if tool == "rustc" else "--version"], cwd, env,
                                  evidence, f"{label}-version-{channel}-{tool}")
            records[f"{channel}-{tool}"] = {"path": str(path), "realpath": str(path.resolve()),
                                              "sha256": sha256(path), "version": read_output(version).strip()}
    for release, commit in host_compilers:
        validate_host_metadata(records[release + "-rustc"]["version"], release, commit)
    for tool in ("rustup", "clang-18", "bpf-linker", "bpftool", "python3"):
        query = "--help" if tool == "rustup" else "--version"
        output = run_command([tool, query], cwd, env, evidence, f"{label}-version-{tool}")
        version = read_output(output, preserve_newlines=tool == "rustup")
        records[tool]["version"] = rustup_version_banner(version) if tool == "rustup" else version.strip()
    if records["bpf-linker"]["version"] != f"bpf-linker {BPF_LINKER}":
        raise CheckError(f"bpf-linker must be {BPF_LINKER}")
    resource = run_command(["clang-18", "-print-resource-dir"], cwd, env, evidence,
                           label + "-clang-resource")
    resource_dir = Path(read_output(resource).strip())
    if not resource_dir.is_absolute() or not resource_dir.is_dir():
        raise CheckError("clang returned an invalid resource directory")
    records["clang-18"]["resource_dir"] = str(resource_dir)
    packages = run_command(["dpkg-query", "-W", "-f=${Package}=${Version}\n",
                            "clang-18", "linux-libc-dev", "libc6-dev"], cwd, env,
                           evidence, label + "-packages")
    records["packages"] = read_output(packages).strip()
    if not records["packages"]:
        raise CheckError("empty compiler/header package receipt")
    write_json(evidence / (label + ".json"), records)
    return records


def extract_snapshot(archive_path: Path, source: Path) -> dict[str, str]:
    """Materialize only bounded ordinary files/directories from immutable Git blobs."""
    digests = {}
    total = 0
    with tarfile.open(archive_path, "r:") as archive:
        for count, member in enumerate(archive, 1):
            relative = PurePosixPath(member.name)
            if (count > 100_000 or relative.is_absolute() or not relative.parts
                    or any(part in ("", ".", "..", ".git") for part in relative.parts)
                    or "\\" in member.name or not (member.isfile() or member.isdir())):
                raise CheckError(f"unsafe snapshot archive entry: {member.name}")
            destination = source.joinpath(*relative.parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            total += member.size
            if member.name in digests or member.size > 256 * 1024 * 1024 or total > 1024 * 1024 * 1024:
                raise CheckError("duplicate or oversized snapshot input")
            destination.parent.mkdir(parents=True, exist_ok=True)
            stream = archive.extractfile(member)
            if stream is None:
                raise CheckError(f"missing snapshot payload: {member.name}")
            with stream, destination.open("xb") as target:
                shutil.copyfileobj(stream, target)
            destination.chmod(0o755 if member.mode & 0o111 else 0o644)
            digests[member.name] = sha256(destination)
    if not digests:
        raise CheckError("empty source snapshot")
    return digests


def regular_object(path: Path) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise CheckError(f"missing object {path}: {error}") from error
    if not stat.S_ISREG(metadata.st_mode):
        raise CheckError(f"object must be a regular non-symlink file: {path}")
    if metadata.st_size == 0:
        raise CheckError(f"empty object: {path}")
    return metadata


def _elf_sections(path: Path, name: str) -> tuple[bytes, dict[str, bytes]]:
    """Split an ELF64 object into its section-header table and named sections.

    Duplicate section names gain an occurrence suffix so no bytes are silently
    dropped. Anything malformed fails closed: the caller treats the object as
    genuinely different, never as canonically equal.
    """
    try:
        data = path.read_bytes()
    except OSError as error:
        raise CheckError(f"{name}: cannot read object: {error}") from error
    if len(data) < 64 or data[0:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise CheckError(f"{name}: not a 64-bit little-endian ELF object")
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    (e_shentsize,) = struct.unpack_from("<H", data, 0x3A)
    (e_shnum,) = struct.unpack_from("<H", data, 0x3C)
    (e_shstrndx,) = struct.unpack_from("<H", data, 0x3E)
    if e_shentsize != 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise CheckError(f"{name}: malformed ELF section table")
    table_end = e_shoff + e_shentsize * e_shnum
    if e_shoff > len(data) or table_end > len(data):
        raise CheckError(f"{name}: ELF section table runs past end of file")
    header_table = data[e_shoff:table_end]
    headers = [data[offset:offset + 64] for offset in range(e_shoff, table_end, 64)]
    str_header = headers[e_shstrndx]
    (_str_name, _str_type, _str_flags, _str_addr, str_offset, str_size) = struct.unpack_from(
        "<IIQQQQ", str_header, 0)
    if str_offset + str_size > len(data):
        raise CheckError(f"{name}: ELF string table runs past end of file")
    strtab = data[str_offset:str_offset + str_size]

    def section_name(offset: int) -> str:
        end = strtab.find(b"\x00", offset)
        if offset >= len(strtab) or end < 0:
            raise CheckError(f"{name}: bad ELF section name offset {offset}")
        try:
            return strtab[offset:end].decode("ascii")
        except UnicodeDecodeError as error:
            raise CheckError(f"{name}: non-ASCII ELF section name") from error

    sections: dict[str, bytes] = {}
    seen: dict[str, int] = {}
    for header in headers[1:]:
        (name_offset, _type, _flags, _addr, offset, size) = struct.unpack_from(
            "<IIQQQQ", header, 0)
        if offset + size > len(data):
            raise CheckError(f"{name}: ELF section runs past end of file")
        plain = section_name(name_offset)
        seen[plain] = seen.get(plain, 0) + 1
        key = plain if seen[plain] == 1 else f"{plain}#{seen[plain]}"
        sections[key] = size.to_bytes(8, "little") + data[offset:offset + size]
    return header_table, sections


def _btf_string_set(btf: bytes, name: str) -> bytes:
    """The sorted NUL-joined BTF string table: every type, var and field name."""
    if len(btf) < 24:
        raise CheckError(f"{name}: truncated .BTF section")
    (magic, version, _flags, hdr_len, type_off, type_len, str_off, str_len) = struct.unpack_from(
        "<HBBIIIII", btf, 0)
    if magic != BTF_MAGIC or version != BTF_VERSION or hdr_len < 24 or hdr_len > len(btf):
        raise CheckError(f"{name}: bad .BTF header")
    # Area offsets count from the end of the header.
    type_start, str_start = hdr_len + type_off, hdr_len + str_off
    if type_start + type_len > len(btf) or str_start + str_len > len(btf):
        raise CheckError(f"{name}: .BTF area runs past end of section")
    if str_len == 0 or btf[str_start] != 0:
        raise CheckError(f"{name}: bad .BTF string table")
    entries = [entry for entry in btf[str_start:str_start + str_len].split(b"\x00") if entry]
    return b"\x00".join(sorted(entries))


def _btf_ext_header(ext: bytes, name: str) -> None:
    """Validate the .BTF.ext header and area bounds; the bytes compare exact.

    The observed type-order flips never touch .BTF.ext (only data-struct
    IDs permute, and those are not func-referenced). A future flip reaching
    a func-referenced type fails loudly on the byte comparison below, with
    full evidence, instead of being silently normalized.
    """
    if len(ext) < 24:
        raise CheckError(f"{name}: truncated .BTF.ext section")
    (magic, version, _flags, hdr_len, func_off, func_len, line_off, line_len) = struct.unpack_from(
        "<HBBIIIII", ext, 0)
    if magic != BTF_MAGIC or version != BTF_VERSION or hdr_len not in (24, 32) or hdr_len > len(ext):
        raise CheckError(f"{name}: bad .BTF.ext header")
    areas = [(func_off, func_len), (line_off, line_len)]
    if hdr_len == 32:
        (core_off, core_len) = struct.unpack_from("<II", ext, 24)
        areas.append((core_off, core_len))
    for area_off, area_len in areas:
        if hdr_len + area_off + area_len > len(ext):
            raise CheckError(f"{name}: .BTF.ext area runs past end of section")


def _btf_c_dump_sorted(path: Path, name: str) -> str:
    """The bpftool C dump with lines sorted: the BTF type multiset in name form.

    bpftool prints types by name without type IDs, so a pure type-order
    permutation sorts to identical text while any added, removed or reshaped
    type changes the multiset. Both sides always use this run's bpftool, so
    no cross-version text skew can pass or fail the comparison.
    """
    bpftool = shutil.which("bpftool")
    if bpftool is None:
        raise CheckError(f"{name}: bpftool is required for BTF-order adjudication")
    try:
        completed = subprocess.run([bpftool, "btf", "dump", "file", str(path), "format", "c"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as error:
        raise CheckError(f"{name}: bpftool BTF dump failed: {error}") from error
    if completed.returncode != 0 or not completed.stdout.strip():
        raise CheckError(f"{name}: bpftool BTF dump failed: {completed.stderr.strip()[:200]}")
    return "\n".join(sorted(completed.stdout.splitlines()))


def _canonical_projection(path: Path, name: str, dump_c) -> dict[str, str]:
    """Order-insensitive identity of an object: exact sections plus BTF meaning."""
    header_table, sections = _elf_sections(path, name)
    btf = sections.pop(".BTF", None)
    ext = sections.pop(".BTF.ext", None)
    digest = hashlib.sha256()
    digest.update(header_table)
    for key in sorted(sections):
        digest.update(key.encode("ascii"))
        digest.update(sections[key])
    projection = {"sections": digest.hexdigest()}
    if (btf is None) != (ext is None):
        raise CheckError(f"{name}: .BTF and .BTF.ext must come as a pair")
    if btf is None:
        projection["btf"] = "absent"
        return projection
    content = btf[8:]
    projection["btf_size"] = str(len(content))
    projection["btf_strings"] = hashlib.sha256(_btf_string_set(content, name)).hexdigest()
    projection["btf_c_dump"] = hashlib.sha256(dump_c(path, name).encode("utf-8")).hexdigest()
    _btf_ext_header(ext[8:], name)
    projection["btf_ext"] = hashlib.sha256(ext).hexdigest()
    return projection


def _objects_identical(left: Path, right: Path) -> bool:
    with left.open("rb") as first, right.open("rb") as second:
        while True:
            a, b = first.read(1024 * 1024), second.read(1024 * 1024)
            if a != b:
                return False
            if not a:
                return True


def _strict_verdict(name: str, baseline: Path, candidate: Path, dump_c) -> str:
    """The strict per-object verdict, raising CheckError on any difference."""
    # Fast path: whole bytes, including all debug/BTF/relocation sections.
    if _objects_identical(baseline, candidate):
        return "exact"
    try:
        left = _canonical_projection(baseline, name, dump_c)
        right = _canonical_projection(candidate, name, dump_c)
    except CheckError as error:
        raise CheckError(f"default object differs: {name} ({error})") from error
    if left != right:
        raise CheckError(f"default object differs: {name}")
    return "btf-order-only"


def compare_objects(baseline: dict[str, Path], candidate: dict[str, Path],
                    dump_c=_btf_c_dump_sorted) -> dict[str, str]:
    """Compare whole bytes, accepting a proven BTF type-order permutation.

    Returns per-object verdicts ("exact" or "btf-order-only"). The BTF
    emitter permutes type order between identical-input builds, so a
    whole-byte mismatch with identical code sections and identical BTF
    meaning (type multiset, string set, line records) is accepted and
    recorded. Anything else, including any fallback-tool failure, raises.
    """
    identities = set()
    for side, objects in (("baseline", baseline), ("candidate", candidate)):
        if set(objects) != set(OBJECT_NAMES):
            raise CheckError(f"{side} must contain exactly the three default objects")
        for name in OBJECT_NAMES:
            metadata = regular_object(objects[name])
            identity = (metadata.st_dev, metadata.st_ino)
            if identity in identities:
                raise CheckError(f"baseline/candidate object alias: {objects[name]}")
            identities.add(identity)
    verdicts = {}
    for name in OBJECT_NAMES:
        verdicts[name] = _strict_verdict(name, baseline[name], candidate[name], dump_c)
    return verdicts


def _allowed_text(value, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise CheckError(f"allowed-change record has an empty {field}")
    if len(value) > ALLOWED_CHANGE_TEXT_LIMIT:
        raise CheckError(f"allowed-change record {field} exceeds {ALLOWED_CHANGE_TEXT_LIMIT} characters")
    if any(not character.isprintable() for character in value):
        raise CheckError(f"allowed-change record {field} must be printable single-line text")
    return value


def _allowed_section_name(value) -> str:
    if (not isinstance(value, str) or not value or len(value) > ALLOWED_CHANGE_SECTION_NAME_LIMIT
            or any(not character.isascii() or not character.isprintable() for character in value)):
        raise CheckError("allowed-change record section names must be short printable ASCII")
    return value


def _allowed_deltas(value) -> dict[str, int]:
    if not isinstance(value, dict) or len(value) > ALLOWED_CHANGE_SECTIONS_LIMIT:
        raise CheckError("allowed-change record deltas must map at most "
                         f"{ALLOWED_CHANGE_SECTIONS_LIMIT} sections")
    deltas = {}
    for section, delta in value.items():
        if type(delta) is not int or delta == 0:
            raise CheckError("allowed-change record deltas must be nonzero integers")
        deltas[_allowed_section_name(section)] = delta
    return deltas


def _allowed_added(value) -> dict[str, int]:
    if not isinstance(value, dict) or len(value) > ALLOWED_CHANGE_SECTIONS_LIMIT:
        raise CheckError("allowed-change record additions must map at most "
                         f"{ALLOWED_CHANGE_SECTIONS_LIMIT} sections")
    added = {}
    for section, size in value.items():
        if type(size) is not int or size <= 0:
            raise CheckError("allowed-change record additions need a positive size")
        added[_allowed_section_name(section)] = size
    return added


def _allowed_removed(value) -> list[str]:
    if not isinstance(value, list) or len(value) > ALLOWED_CHANGE_SECTIONS_LIMIT:
        raise CheckError("allowed-change record removals must list at most "
                         f"{ALLOWED_CHANGE_SECTIONS_LIMIT} sections")
    removed = [_allowed_section_name(section) for section in value]
    if len(set(removed)) != len(removed):
        raise CheckError("allowed-change record must not remove a section twice")
    return removed


def _allowed_changed_object(value) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {"deltas", "added", "removed"}:
        raise CheckError("allowed-change record changed objects must carry exactly "
                         "deltas, added and removed")
    checked = {"deltas": _allowed_deltas(value["deltas"]),
               "added": _allowed_added(value["added"]),
               "removed": _allowed_removed(value["removed"])}
    roles = [set(checked["deltas"]), set(checked["added"]), set(checked["removed"])]
    if sum(len(role) for role in roles) != len(set().union(*roles)):
        raise CheckError("allowed-change record must give each section exactly one role")
    return checked


def load_allowed_changes(path: Path, repo: Path) -> list[dict]:
    """Load and strictly validate the reviewed allowed-change record.

    The record lives in the reviewed candidate tree. Each transition
    pins the run-independent diff shape (per-section size deltas plus
    added and removed sections) while every other object must match
    within the run; the revision fields only document which revisions
    produced the recorded shape.
    """
    if not path.is_absolute():
        raise CheckError("allowed-change record must be an absolute path")
    try:
        real = path.resolve(strict=True)
    except OSError as error:
        raise CheckError(f"allowed-change record is unavailable: {error}") from error
    if real != path or not stat.S_ISREG(path.lstat().st_mode):
        raise CheckError("allowed-change record must be a regular non-symlink file")
    if not path.is_relative_to(repo):
        raise CheckError("allowed-change record must live in the reviewed repository tree")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CheckError(f"allowed-change record is not valid JSON: {error}") from error
    if not isinstance(document, dict) or set(document) != {"version", "transitions"}:
        raise CheckError("allowed-change record must carry exactly version and transitions")
    if type(document["version"]) is not int or document["version"] != ALLOWED_CHANGE_RECORD_VERSION:
        raise CheckError(f"allowed-change record version must be {ALLOWED_CHANGE_RECORD_VERSION}")
    transitions = document["transitions"]
    if not isinstance(transitions, list) or not transitions:
        raise CheckError("allowed-change record must list at least one transition")
    if len(transitions) > ALLOWED_CHANGE_TRANSITIONS_LIMIT:
        raise CheckError("allowed-change record must list at most "
                         f"{ALLOWED_CHANGE_TRANSITIONS_LIMIT} transitions")
    seen = []
    for transition in transitions:
        if not isinstance(transition, dict) or set(transition) != {
                "lane", "rationale", "baseline_revision", "candidate_revision",
                "identical", "changed"}:
            raise CheckError("allowed-change transitions must carry exactly lane, rationale, "
                             "revisions, identical and changed")
        identical, changed = transition["identical"], transition["changed"]
        if (not isinstance(identical, list) or not isinstance(changed, dict) or not changed
                or any(name not in OBJECT_NAMES for name in identical)
                or any(name not in OBJECT_NAMES for name in changed)
                or len(set(identical)) != len(identical)
                or set(identical) & set(changed)
                or set(identical) | set(changed) != set(OBJECT_NAMES)):
            raise CheckError("allowed-change transitions must partition the three default "
                             "objects into identical and changed, changing at least one")
        checked = {"identical": list(identical),
                   "changed": {name: _allowed_changed_object(spec) for name, spec in changed.items()}}
        for field in ("lane", "rationale", "baseline_revision", "candidate_revision"):
            checked[field] = _allowed_text(transition[field], field)
        if checked in seen:
            raise CheckError("allowed-change record must not repeat a transition")
        seen.append(checked)
    return seen


def section_sizes(path: Path, name: str) -> dict[str, int]:
    """Per-section content sizes, keyed like the canonical projection."""
    _, sections = _elf_sections(path, name)
    return {section: len(content) - 8 for section, content in sections.items()}


def _transition_matches(transition: dict, baseline: dict[str, Path],
                        candidate: dict[str, Path], dump_c) -> bool:
    """Whether the built sides show exactly the recorded shape."""
    try:
        for name in transition["identical"]:
            _strict_verdict(name, baseline[name], candidate[name], dump_c)
        for name, spec in transition["changed"].items():
            try:
                _strict_verdict(name, baseline[name], candidate[name], dump_c)
            except CheckError:
                pass
            else:
                return False
            base_sizes = section_sizes(baseline[name], name)
            cand_sizes = section_sizes(candidate[name], name)
            actual_added = {section: cand_sizes[section] for section in cand_sizes
                            if section not in base_sizes}
            actual_removed = sorted(section for section in base_sizes if section not in cand_sizes)
            if actual_added != spec["added"] or actual_removed != sorted(spec["removed"]):
                return False
            for section in set(base_sizes) & set(cand_sizes):
                if cand_sizes[section] - base_sizes[section] != spec["deltas"].get(section, 0):
                    return False
            for section in spec["deltas"]:
                if section not in base_sizes or section not in cand_sizes:
                    return False
    except CheckError:
        return False
    return True


def match_allowed_change(transitions: list[dict], baseline: dict[str, Path],
                         candidate: dict[str, Path],
                         dump_c=_btf_c_dump_sorted) -> dict | None:
    """The recorded transition whose shape the built sides show, if any.

    Shape-only: the identical objects must match within the run while
    each changed object must differ by exactly the recorded per-section
    size deltas, additions and removals. Anything else returns None.
    """
    for transition in transitions:
        if _transition_matches(transition, baseline, candidate, dump_c):
            return transition
    return None


def observed_shape_summary(baseline: dict[str, Path], candidate: dict[str, Path]) -> str:
    """One stderr block describing the observed diff shape for the next record."""
    lines = ["bpf-noninterference: no allowed-change transition matches; observed shape:"]
    for name in OBJECT_NAMES:
        try:
            verdict = _strict_verdict(name, baseline[name], candidate[name], _btf_c_dump_sorted)
        except CheckError:
            pass
        else:
            lines.append(f"  {name}: {verdict}")
            continue
        try:
            base_sizes = section_sizes(baseline[name], name)
            cand_sizes = section_sizes(candidate[name], name)
        except CheckError as error:
            lines.append(f"  {name}: differs (unparsed: {error})")
            continue
        added = sorted(section for section in cand_sizes if section not in base_sizes)
        removed = sorted(section for section in base_sizes if section not in cand_sizes)
        deltas = {section: cand_sizes[section] - base_sizes[section]
                  for section in sorted(set(base_sizes) & set(cand_sizes))
                  if cand_sizes[section] != base_sizes[section]}
        lines.append(f"  {name}: differs deltas={deltas} added={added} removed={removed}")
    return "\n".join(lines)


def compare_with_allowed_changes(baseline: dict[str, Path], candidate: dict[str, Path],
                                 transitions: list[dict],
                                 dump_c=_btf_c_dump_sorted) -> tuple[dict[str, str], dict | None]:
    """Compare strictly, admitting exactly a recorded content transition.

    Returns the per-object verdicts and the matched transition (None when
    the strict comparison already passes: the record is never consulted
    for identical sides). Anything unrecorded raises the strict failure.
    """
    try:
        return compare_objects(baseline, candidate, dump_c), None
    except CheckError:
        matched = match_allowed_change(transitions, baseline, candidate, dump_c)
        if matched is None:
            raise
        verdicts = {}
        for name in OBJECT_NAMES:
            try:
                verdicts[name] = _strict_verdict(name, baseline[name], candidate[name], dump_c)
            except CheckError:
                verdicts[name] = "allowed-change"
        return verdicts, matched


def select_out_dir(messages: str, package_id: str, scratch: Path) -> Path:
    out_dirs = []
    finished = []
    for line in messages.splitlines():
        message = json.loads(line)
        if message.get("reason") == "build-script-executed" and message.get("package_id") == package_id:
            out_dirs.append(message["out_dir"])
        if message.get("reason") == "build-finished":
            finished.append(message.get("success"))
    if finished != [True] or len(out_dirs) != 1:
        raise CheckError("Cargo must report one successful build and one root-package OUT_DIR")
    path = Path(out_dirs[0])
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise CheckError("Cargo OUT_DIR must be an absolute non-symlink path")
    if not path.is_relative_to(scratch) or not path.is_dir():
        raise CheckError("Cargo OUT_DIR is outside the owned fresh build scratch")
    return path


def coordinator_identity() -> dict:
    directory = COORDINATOR_DIRECTORY
    return {name: {"path": str(directory / name), "sha256": sha256(directory / name)}
            for name in ("check-bpf-noninterference.py", "offline-dependencies.py", "_loader.py")}


def nightly_source(rustc: Path, cwd: Path, env: dict[str, str], evidence: Path, label: str) -> dict:
    output = run_command([str(rustc), "--print", "sysroot"], cwd, env, evidence, label)
    value = read_output(output).strip()
    sysroot = Path(value)
    if (not value or "\n" in value or not sysroot.is_absolute()
            or sysroot.resolve(strict=True) != sysroot or not sysroot.is_dir()):
        raise CheckError("selected nightly rustc returned an invalid sysroot path")
    manifest = sysroot / "lib/rustlib/src/rust/library/sysroot/Cargo.toml"
    lock = sysroot / "lib/rustlib/src/rust/library/Cargo.lock"
    try:
        for path in (manifest, lock):
            regular_object(path)
            if path.resolve(strict=True) != path:
                raise CheckError(f"nightly source contains a symbolic link: {path}")
    except (OSError, CheckError) as error:
        raise CheckError(f"selected nightly source is unavailable: {error}") from error
    return {"rustc": str(rustc), "sysroot": str(sysroot),
            "manifest": str(manifest), "manifest_sha256": sha256(manifest),
            "lock": str(lock), "lock_sha256": sha256(lock)}


@contextlib.contextmanager
def helper_environment(environment: dict[str, str]):
    """Use the same scrubbed inputs and owned temp directory inside finite helpers."""
    previous = dict(os.environ)
    previous_temporary = tempfile.tempdir
    try:
        os.environ.clear()
        os.environ.update(environment)
        tempfile.tempdir = environment["TMPDIR"]
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)
        tempfile.tempdir = previous_temporary


def copy_payload(helper, supplied: Path, owned: Path) -> None:
    """Copy only the validator's regular entries, with its admitted modes."""
    inventory = helper.payload_inventory(supplied)
    owned.mkdir(mode=0o755)
    owned.chmod(0o755)
    for relative, kind, executable, digest in inventory:
        destination = owned / relative
        if kind == "directory":
            destination.mkdir(parents=True, exist_ok=True, mode=0o755)
            destination.chmod(0o755)
        else:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            helper._copy_regular(supplied / relative, destination)
            destination.chmod(0o755 if executable else 0o644)
            if sha256(destination) != digest:
                raise CheckError(f"payload input changed during copy: {relative}")
    if helper.payload_inventory(owned) != inventory:
        raise CheckError("copied payload inventory changed")


def verify_home_configuration(home: Path, expected: bytes | None) -> None:
    """Admit only the exact generated replacement config in a private home."""
    for relative in ("config", "config.toml", "credentials", "credentials.toml"):
        path = home / relative
        if relative == "config.toml" and expected is not None:
            if not stat.S_ISREG(path.lstat().st_mode) or path.read_bytes() != expected:
                raise CheckError("generated Cargo configuration changed")
        elif os.path.lexists(path):
            raise CheckError(f"unreviewed private Cargo configuration: {path}")


def build_snapshot(repo: Path, revision: str, scratch: Path, evidence: Path, *,
                   host_compiler: tuple[str, str] = (RELEASE_RUST, RELEASE_COMMIT),
                   host_compilers: tuple[tuple[str, str], ...] = ((RELEASE_RUST, RELEASE_COMMIT),),
                   offline_payload: Path | None = None) -> dict[str, Path]:
    if (scratch.name != evidence.name + "-scratch" or scratch.parent != evidence.parent
            or evidence.name not in {"baseline", "candidate"}):
        raise CheckError("snapshot paths must belong to one owned comparison directory")
    owner = json.loads((scratch.parent / "ownership.json").read_text(encoding="utf-8"))
    if owner != {"pid": os.getpid(), "repo": str(repo)}:
        raise CheckError("comparison scratch ownership mismatch")
    if os.path.lexists(scratch):
        raise CheckError("snapshot source/config scratch must be absent")
    scratch.mkdir(mode=0o700)
    source = scratch / "source"
    source.mkdir()
    (scratch / "tmp").mkdir(mode=0o700)
    evidence.mkdir(mode=0o700)
    logical = scratch.parent / "logical/source"
    with logical_source_alias(source, logical) as verify:
        return _build_snapshot(repo, revision, scratch, evidence, source, logical, verify,
                               host_compiler, host_compilers, offline_payload)


def _build_snapshot(repo: Path, revision: str, scratch: Path, evidence: Path,
                    source: Path, logical: Path, verify, host_compiler: tuple[str, str],
                    host_compilers: tuple[tuple[str, str], ...], offline_payload: Path | None):
    def command(*args, **kwargs):
        verify()
        result = run_command(*args, **kwargs)
        verify()
        return result

    env = clean_environment(scratch)
    coordinator = coordinator_identity()
    before = tool_identity(source, env, evidence, "tools-before", host_compilers=host_compilers)
    archive = command(["git", "-C", str(repo), "archive", "--format=tar", revision],
                          source, env, evidence, "git-archive", stdout_path=evidence / "source.tar")
    source_digests = extract_snapshot(archive, source)
    validate_snapshot_compiler((source / ".release-rust-version").read_text(),
                               (source / "build_support/semantic_rustc.rs").read_text(), host_compiler)
    release, commit = host_compiler
    selected_host = {"release": release, "commit": commit,
                     "cargo": before[release + "-cargo"], "rustc": before[release + "-rustc"]}
    host_env = dict(env, RUSTC=selected_host["rustc"]["path"])
    host_cargo = selected_host["cargo"]["path"]
    tree = command(["git", "-C", str(repo), "rev-parse", revision + "^{tree}"],
                       source, env, evidence, "source-tree")
    nightly_rustc = Path(before[BPF_RUST + "-rustc"]["path"])
    nightly = nightly_source(nightly_rustc, source, env, evidence, "nightly-source-before")
    receipt = {"revision": revision, "tree": read_output(tree).strip(), "archive_sha256": sha256(archive),
               "source": {"physical": str(source), "logical": str(logical)},
               "lockfiles": {name: sha256(source / name) for name in ("Cargo.lock", "crates/ebpf/Cargo.lock")},
               "build_environment": {key: host_env[key] for key in ("CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_JOBS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC")},
               "host_compiler": selected_host,
               "tools": before, "coordinator": coordinator, "nightly_source": nightly,
               "acquisition_mode": "verified-payload" if offline_payload else "online"}
    write_json(evidence / "snapshot.json", receipt)
    configuration = None
    payload_receipts = None
    if offline_payload is None:
        command(["python3", "-I", "scripts/prepare-dependencies.py"], source, env,
                    evidence, "prepare-dependencies", timeout=600)
        verify_home_configuration(Path(env["CARGO_HOME"]), None)
        command([host_cargo, "fetch", "--locked", "--manifest-path", str(logical / "Cargo.toml")],
                    source, host_env, evidence, "fetch-root", timeout=900)
        command(["./scripts/cargo.sh", "+" + BPF_RUST, "fetch", "--locked", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")],
                    source, env, evidence, "fetch-bpf", timeout=900)
        command(["./scripts/cargo.sh", "+" + BPF_RUST, "fetch", "--locked", "--manifest-path", nightly["manifest"]],
                    source, env, evidence, "fetch-sysroot", timeout=900)
    else:
        receipt["offline_payload_input"] = str(offline_payload)
        write_json(evidence / "snapshot.json", receipt)
        helper = load_path(COORDINATOR_DIRECTORY / "offline-dependencies.py")
        preparer = load_path(source / "scripts/prepare-dependencies.py")
        env.update(CARGO_NET_OFFLINE="true")
        host_env.update(CARGO_NET_OFFLINE="true")
        try:
            with helper_environment(env):
                supplied, payload_tool = helper._verify_payload_contents(source, offline_payload, nightly_rustc, preparer)
                owned_payload = scratch / "offline-payload"
                copy_payload(helper, offline_payload, owned_payload)
                copied_receipt, _ = helper._verify_payload_contents(
                    source, owned_payload, nightly_rustc, preparer, reconstruct=False
                )
                configuration = helper.replacement_config(
                    owned_payload, copied_receipt["observed_inputs"]["shared_git"]
                )
        except helper.OfflineDependencyError as error:
            raise CheckError(f"offline payload refused: {error}") from error
        (Path(env["CARGO_HOME"]) / "config.toml").write_bytes(configuration)
        (evidence / "cargo-config.toml").write_bytes(configuration)
        payload_receipts = {"supplied": supplied, "copied": copied_receipt,
                            "nightly_rustc": payload_tool,
                            "config_path": str(Path(env["CARGO_HOME"]) / "config.toml"),
                            "config_sha256": sha256(evidence / "cargo-config.toml")}
        receipt["offline_payload"] = payload_receipts
        write_json(evidence / "snapshot.json", receipt)
        verify_home_configuration(Path(env["CARGO_HOME"]), configuration)
        command([host_cargo, "fetch", "--locked", "--offline", "--manifest-path", str(logical / "Cargo.toml")],
                    source, host_env, evidence, "fetch-root", timeout=900)
        command(["./scripts/cargo.sh", "+" + BPF_RUST, "fetch", "--locked", "--offline", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")],
                    source, env, evidence, "fetch-bpf", timeout=900)
        command(["./scripts/cargo.sh", "+" + BPF_RUST, "fetch", "--locked", "--offline", "--manifest-path", nightly["manifest"]],
                    source, env, evidence, "fetch-sysroot", timeout=900)
    # build.rs invokes nested nightly Cargo: propagate offline there too.
    env["CARGO_NET_OFFLINE"] = "true"
    host_env["CARGO_NET_OFFLINE"] = "true"
    metadata_log = command([host_cargo, "metadata", "--locked", "--offline",
                            "--no-deps", "--format-version", "1", "--manifest-path", str(logical / "Cargo.toml")],
                           source, host_env, evidence, "metadata")
    metadata = json.loads(read_output(metadata_log))
    packages = [package for package in metadata["packages"]
                if package["name"] == "p11scope" and package["manifest_path"] == str(logical / "Cargo.toml")]
    if len(packages) != 1 or metadata["workspace_root"] != str(logical):
        raise CheckError("metadata must identify exactly the snapshot's root p11scope package")
    build_log = command([host_cargo, "build", "--locked", "--offline", "--lib",
                         "--no-default-features", "--message-format=json", "--manifest-path", str(logical / "Cargo.toml")], source, host_env, evidence,
                            "build", timeout=1800)
    out_dir = select_out_dir(read_output(build_log), packages[0]["id"], scratch)
    identity_receipt = out_dir / "p11scope-identity-build-info.txt"
    if identity_receipt.exists():
        regular_object(identity_receipt)
        shutil.copyfile(identity_receipt, evidence / identity_receipt.name)
    objects = {}
    copied = evidence / "objects"
    copied.mkdir(mode=0o700)
    sections = []
    original_identities = set()
    for name in OBJECT_NAMES:
        original = out_dir / name
        metadata = regular_object(original)
        identity = (metadata.st_dev, metadata.st_ino)
        if identity in original_identities:
            raise CheckError(f"root-package output object alias: {name}")
        original_identities.add(identity)
        destination = copied / name
        shutil.copyfile(original, destination)
        objects[name] = destination
        summary = command(["llvm-readelf", "--sections", "--wide", str(destination)],
                              source, env, evidence, "sections-" + name)
        sections.extend([name + "\n", read_output(summary)])
    (evidence / "sections.txt").write_text("\n".join(sections), encoding="utf-8")
    verify_home_configuration(Path(env["CARGO_HOME"]), configuration)
    if nightly_source(nightly_rustc, source, env, evidence, "nightly-source-after") != nightly:
        raise CheckError("selected nightly source changed during the snapshot build")
    if payload_receipts is not None:
        try:
            with helper_environment(env):
                for name, payload in (("supplied", offline_payload), ("copied", owned_payload)):
                    final, _ = helper._verify_payload_contents(
                        source, payload, nightly_rustc, preparer, reconstruct=False
                    )
                    if final != payload_receipts[name]:
                        raise CheckError(f"{name} offline payload receipt changed")
        except helper.OfflineDependencyError as error:
            raise CheckError(f"offline payload changed: {error}") from error
    for relative, digest in source_digests.items():
        if sha256(source / relative) != digest:
            raise CheckError(f"tracked snapshot input changed during build: {relative}")
    after = tool_identity(source, env, evidence, "tools-after", host_compilers=host_compilers)
    if before != after:
        raise CheckError("tool identity changed during the snapshot build")
    if coordinator_identity() != coordinator:
        raise CheckError("coordinator helper identity changed during the snapshot build")
    receipt.update({"out_dir": str(out_dir), "offline_nested_cargo": True,
                    "objects": {name: {"path": str(objects[name]), "original_path": str(out_dir / name),
                                       "sha256": sha256(objects[name]), "size": objects[name].stat().st_size}
                                for name in OBJECT_NAMES}})
    write_json(evidence / "snapshot.json", receipt)
    return objects


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--repeat-baseline", action="store_true")
    parser.add_argument("--allowed-change-record", type=Path)
    parser.add_argument("--baseline-offline-payload", type=Path)
    parser.add_argument("--candidate-offline-payload", type=Path)
    options = parser.parse_args()
    try:
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise CheckError("the reviewed recipe requires Linux x86-64")
        validate_path(dict(os.environ))
        if (options.baseline_offline_payload is None) != (options.candidate_offline_payload is None):
            raise CheckError("both baseline and candidate offline payload paths are required")
        repo, work = options.repo, options.work
        if not repo.is_absolute() or repo.resolve(strict=True) != repo or not repo.is_dir():
            raise CheckError("repo must be an existing absolute non-symlink directory")
        if (not work.is_absolute() or work.parent.resolve(strict=True) != work.parent
                or Path(os.path.normpath(str(work))) != work or os.path.lexists(work)
                or work.is_relative_to(repo)):
            raise CheckError("work must be an absent absolute directory outside repo, with a non-symlink parent")
        for payload in (options.baseline_offline_payload, options.candidate_offline_payload):
            if payload is not None and (not payload.is_absolute() or payload.resolve(strict=True) != payload
                    or not payload.is_dir() or payload.is_relative_to(work) or work.is_relative_to(payload)):
                raise CheckError("offline payload must be an absolute real directory disjoint from owned work")
        if options.repeat_baseline and options.allowed_change_record is not None:
            raise CheckError("repeat-baseline is a strict self-check; it takes no allowed-change record")
        transitions = (load_allowed_changes(options.allowed_change_record, repo)
                       if options.allowed_change_record is not None else None)
        work.mkdir(mode=0o700)
        write_json(work / "ownership.json", {"pid": os.getpid(), "repo": str(repo)})
        (work / "logical").mkdir(mode=0o700)
        revisions = []
        for side, revision in (("baseline", options.baseline), ("candidate", options.candidate)):
            output = run_command(["git", "-C", str(repo), "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"],
                                 repo, dict(os.environ), work, "resolve-" + side)
            resolved = read_output(output).strip()
            if len(resolved) != 40 or any(c not in "0123456789abcdef" for c in resolved):
                raise CheckError("Git did not resolve one full commit ID")
            revisions.append(resolved)
        baseline, candidate = revisions
        if (baseline == candidate) != options.repeat_baseline:
            raise CheckError("integration needs distinct commits; equal commits need explicit --repeat-baseline")
        release = (RELEASE_RUST, RELEASE_COMMIT)
        selected = []
        # Refuse either immutable pin/guard before paying for the first build.
        # The extracted archive is checked again at its actual consumption seam.
        for side, revision in zip(("baseline", "candidate"), revisions):
            values = []
            for name, relative in (("pin", ".release-rust-version"), ("guard", "build_support/semantic_rustc.rs")):
                path = run_command(["git", "-C", str(repo), "show", revision + ":" + relative],
                                   repo, dict(os.environ), work, "compiler-" + side + "-" + name)
                values.append(read_output(path))
            earlier = BASELINE_RELEASES if side == "baseline" or options.repeat_baseline else ()
            compiler = next((pair for pair in earlier if pair[0] == values[0].strip()), release)
            validate_snapshot_compiler(*values, compiler)
            selected.append(compiler)
        host_compilers = tuple(dict.fromkeys(selected))
        baseline_scratch, candidate_scratch = work / "baseline-scratch", work / "candidate-scratch"
        left = build_snapshot(repo, baseline, baseline_scratch, work / "baseline", host_compiler=selected[0],
                              host_compilers=host_compilers, offline_payload=options.baseline_offline_payload)
        # Object copies and receipts remain; disposable build inputs never
        # become a shared source/configuration target or double the disk peak.
        shutil.rmtree(baseline_scratch)
        right = build_snapshot(repo, candidate, candidate_scratch, work / "candidate", host_compiler=selected[1],
                               host_compilers=host_compilers, offline_payload=options.candidate_offline_payload)
        baseline_receipt = json.loads((work / "baseline/snapshot.json").read_text())
        candidate_receipt = json.loads((work / "candidate/snapshot.json").read_text())
        first, second = baseline_receipt["tools"], candidate_receipt["tools"]
        if first != second:
            raise CheckError("tool identity changed between baseline and candidate builds")
        if (json.loads((work / "baseline/snapshot.json").read_text())["coordinator"]
                != json.loads((work / "candidate/snapshot.json").read_text())["coordinator"]):
            raise CheckError("coordinator identity changed between snapshot builds")
        if (json.loads((work / "baseline/snapshot.json").read_text())["nightly_source"]
                != json.loads((work / "candidate/snapshot.json").read_text())["nightly_source"]):
            raise CheckError("selected nightly source changed between snapshot builds")
        if transitions is None:
            verdicts = compare_objects(left, right)
            allowed = None
        else:
            try:
                verdicts, allowed = compare_with_allowed_changes(left, right, transitions)
            except CheckError:
                print(observed_shape_summary(left, right), file=sys.stderr)
                raise
        mode = "repeat-baseline" if options.repeat_baseline else "integration"
        comparison = {"mode": mode,
                      "baseline": baseline, "candidate": candidate,
                      "host_compilers": {"baseline": baseline_receipt["host_compiler"],
                                         "candidate": candidate_receipt["host_compiler"]},
                      "acquisition_mode": "verified-payload" if options.baseline_offline_payload else "online",
                      "matched_objects": list(OBJECT_NAMES),
                      "verdicts": verdicts}
        if allowed is not None:
            comparison["allowed_change"] = {
                key: allowed[key] for key in ("lane", "rationale", "baseline_revision", "candidate_revision")}
        write_json(work / "comparison.json", comparison)
        if allowed is not None:
            changed = sorted(name for name, verdict in verdicts.items() if verdict == "allowed-change")
            print(f"bpf-noninterference: ALLOWED CHANGE ({allowed['lane']}): {baseline} vs {candidate}: "
                  f"{', '.join(changed)} differ as recorded")
            return 0
        relaxed = sorted(name for name, verdict in verdicts.items() if verdict != "exact")
        if relaxed:
            print(f"bpf-noninterference: {baseline} vs {candidate}: all three objects match "
                  f"(BTF type-order only: {', '.join(relaxed)})")
        else:
            print(f"bpf-noninterference: {baseline} vs {candidate}: all three whole objects match")
        return 0
    except (CheckError, OSError, ValueError, KeyError, tarfile.TarError) as error:
        print(f"bpf-noninterference: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
