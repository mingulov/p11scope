#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Tiny external command fixture; no compiler or real Cargo is invoked."""

import json
import os
from pathlib import Path
import struct
import sys


def elf_object(sections):
    """A minimal 64-bit little-endian relocatable for section-shape tests."""
    names = list(sections)
    shstrtab = b"\x00"
    offsets = {}
    for name in names + [".shstrtab"]:
        offsets[name] = len(shstrtab)
        shstrtab += name.encode("ascii") + b"\x00"
    blob = bytearray(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8)
    blob += struct.pack("<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)
    bodies = {name: sections[name] for name in names}
    bodies[".shstrtab"] = shstrtab
    layout = {}
    for name, body in bodies.items():
        layout[name] = (len(blob), len(body))
        blob += body
    headers = [b"\x00" * 64]
    for name in list(bodies):
        offset, size = layout[name]
        headers.append(struct.pack("<IIQQQQIIQQ", offsets[name], 1, 0, 0, offset, size,
                                   0, 0, 1, 0))
    blob += b"".join(headers)
    struct.pack_into("<Q", blob, 0x28, len(blob) - 64 * len(headers))
    struct.pack_into("<H", blob, 0x3C, len(headers))
    struct.pack_into("<H", blob, 0x3E, len(headers) - 1)
    return bytes(blob)


tool = Path(sys.argv[0]).name
args = sys.argv[1:]
control = json.loads(Path(os.environ["BPF_FIXTURE_CONTROL"]).read_text())
cwd = Path.cwd()
record = {"tool": tool, "argv": args, "cwd": str(cwd)}
record["executable"] = str(Path(sys.argv[0]).absolute())
record["rustc"] = os.environ.get("RUSTC")
manifest = Path(args[args.index("--manifest-path") + 1]) if "--manifest-path" in args else cwd / "Cargo.toml"
if not manifest.is_absolute():
    manifest = cwd / manifest
source = manifest.parent
if manifest == Path(control["sysroot"]) / "lib/rustlib/src/rust/library/sysroot/Cargo.toml":
    source = cwd
elif str(manifest).endswith("/crates/ebpf/Cargo.toml"):
    source = manifest.parents[2]
record["manifest_path"] = str(manifest)
record["source"] = str(source)
if tool == "cargo" and "fetch" in args:
    record["offline"] = os.environ.get("CARGO_NET_OFFLINE")

if tool == "cargo" and "build" in args:
    record["fresh"] = not (cwd / "build-already-ran").exists()
    record["offline"] = os.environ.get("CARGO_NET_OFFLINE")
    home = Path(os.environ["CARGO_HOME"])
    record["home_fresh"] = not (home / "fixture-build-marker").exists()
    record["target"] = os.environ.get("CARGO_TARGET_DIR")
    record["build_dir"] = os.environ.get("CARGO_BUILD_BUILD_DIR")
    record["jobs"] = os.environ.get("CARGO_BUILD_JOBS")
    record["rustflags"] = os.environ.get("CARGO_ENCODED_RUSTFLAGS")
    record["config"] = (home / "config.toml").read_text() if (home / "config.toml").exists() else None
    record["inherited_overrides"] = {key: os.environ[key] for key in (
        "RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_PROFILE_RELEASE_DEBUG", "CFLAGS",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "P11SCOPE_SMALL_RING",
        "P11SCOPE_SMALL_STATE_MAPS", "P11SCOPE_SMALL_DISCOVERY_RING") if key in os.environ}
with Path(os.environ["BPF_FIXTURE_LOG"]).open("a") as log:
    log.write(json.dumps(record) + "\n")

if tool == "rustup":
    if args[:1] == ["which"]:
        directory = control.get("toolchain_dirs", {}).get(
            args[-2], control.get("toolchain_dir", Path(sys.argv[0]).parent))
        print(Path(directory) / args[-1])
    elif args == ["--help"]:
        help_text = control.get("rustup_help", "rustup 1.29.1 (d95a37b6a 2026-08-13)\n\nThe Rust toolchain installer\n\nUsage: rustup [OPTIONS] [COMMAND]\n")
        if control.get("change_rustup_version") and (cwd / "build-already-ran").exists():
            help_text = "rustup 2.30.1 (012345678 2026-10-09)\n\nThe Rust toolchain installer\n"
        sys.stdout.write(help_text)
        if control.get("rustup_help_status"):
            print("controlled rustup help failure", file=sys.stderr)
            sys.exit(control["rustup_help_status"])
    elif args == ["--version"]:
        sys.exit("rustup --version tripwire: the own-version query must use --help")
    else:
        sys.exit("unexpected rustup query")
elif tool == "clang-18" and args == ["-print-resource-dir"]:
    print(Path(sys.argv[0]).parent)
elif tool == "dpkg-query":
    print("clang-18=1:18.1.8\nlinux-libc-dev=7.0\nlibc6-dev=2.43")
elif tool == "llvm-readelf":
    print(".text PROGBITS .maps PROGBITS .BTF PROGBITS .debug_str PROGBITS")
elif tool == "bpftool" and args == ["--version"]:
    print("bpftool v7.7.0")
elif tool == "cargo" and "metadata" in args:
    if not any((source / name).is_file() for name in ("prepared", "third-party/.prepare-dependencies.lock")):
        sys.exit("metadata before dependency preparation")
    print(json.dumps({"packages": [{"name": "p11scope", "id": "fixture-root-package",
                                  "manifest_path": str(manifest)}],
                      "workspace_root": str(source)}))
elif tool == "cargo" and "fetch" in args:
    if not any((cwd / name).is_file() for name in ("prepared", "third-party/.prepare-dependencies.lock")):
        sys.exit("fetch before dependency preparation")
    if os.environ.get("CARGO_NET_OFFLINE") == "true" and "--offline" not in args:
        sys.exit("fetch unexpectedly offline")
    if str(manifest).endswith("/crates/ebpf/Cargo.toml"):
        (cwd / "bpf-fetched").write_text("yes")
    elif args[-1] == str(Path(control["sysroot"]) / "lib/rustlib/src/rust/library/sysroot/Cargo.toml"):
        if not all((cwd / name).exists() for name in ("root-fetched", "bpf-fetched")):
            sys.exit("sysroot fetch before root and BPF fetches")
        if not control.get("skip_sysroot_fetch"):
            (cwd / "sysroot-fetched").write_text("yes")
    else:
        (cwd / "root-fetched").write_text("yes")
elif tool == "cargo" and "build" in args:
    if (not any((cwd / name).is_file() for name in ("prepared", "third-party/.prepare-dependencies.lock"))
            or not all((cwd / name).is_file() for name in ("root-fetched", "bpf-fetched"))):
        sys.exit("build before dependency preparation and both fetches")
    if control.get("require_sysroot") and not (cwd / "sysroot-fetched").exists():
        sys.exit("build before required sysroot fetch")
    (cwd / "build-already-ran").write_text("yes")
    (home / "fixture-build-marker").write_text("built")
    if control.get("build_failure"):
        sys.exit("controlled Cargo build failure")
    out = Path(os.environ["CARGO_BUILD_BUILD_DIR"]) / "fixture-root/out"
    out.mkdir(parents=True)
    (out / "p11scope-identity-build-info.txt").write_text("executed fixture compiler receipt\n")
    names = ("p11scope-ebpf", "p11scope-ebpf-inventory", "p11scope-ebpf-inventory-callers")
    for name in names:
        payload = b"whole ELF with debug" + name.encode()
        if control.get("path_sensitive_metadata"):
            payload += str(manifest).encode()
        if name == control.get("mutate_flavor"):
            payload += (cwd / "object-source").read_bytes()
        if control.get("elf_objects") and name == control.get("mutate_flavor"):
            (out / name).write_bytes(elf_object({".text": payload, ".maps": b"mapsmaps"}))
        else:
            (out / name).write_bytes(payload)
    if control.get("output") == "empty":
        (out / names[0]).write_bytes(b"")
    if control.get("output") == "missing":
        (out / names[0]).unlink()
    if control.get("output") == "symlink":
        (out / names[0]).unlink()
        (out / names[0]).symlink_to(out / names[1])
    if control.get("output") == "hardlink":
        (out / names[1]).unlink()
        os.link(out / names[0], out / names[1])
    if control.get("output") == "outside":
        out = Path(os.environ["BPF_FIXTURE_CONTROL"]).parent
    message = {"reason": "build-script-executed", "package_id": "fixture-root-package", "out_dir": str(out)}
    if control.get("output") == "foreign":
        message["package_id"] = "another-package"
    if control.get("output") == "malformed":
        print("malformed Cargo JSON")
    elif control.get("output") != "no-root-message":
        print(json.dumps(message))
    if control.get("output") == "duplicate":
        print(json.dumps(message))
    if control.get("output") != "no-finished-message":
        print(json.dumps({"reason": "build-finished", "success": not control.get("finished_failure", False)}))
    if control.get("change_source"):
        (cwd / "object-source").write_text("changed during build")
    if control.get("change_tool"):
        with (Path(control.get("dispatcher", sys.argv[0])).parent / "clang-18").open("a") as changed:
            changed.write("\n# controlled tool replacement\n")
    if control.get("change_dispatcher"):
        with Path(control.get("dispatcher", sys.argv[0])).open("a") as changed:
            changed.write("\n# controlled Cargo dispatcher replacement\n")
    if control.get("change_rustup_content"):
        with (Path(control.get("dispatcher", sys.argv[0])).parent / "rustup").open("a") as changed:
            changed.write("\n# controlled rustup replacement\n")
    if control.get("change_config"):
        (home / "config.toml").write_text("[net]\noffline = false\n")
    if control.get("change_payload"):
        (cwd.parent / "offline-payload/vendor/registry-1.2.3/src.rs").write_text("copied payload corruption")
    if control.get("change_coordinator_helper"):
        with Path(control["change_coordinator_helper"]).open("a") as changed:
            changed.write("\n# coordinator helper changed during build\n")
    if control.get("change_source_alias"):
        source.unlink()
        source.symlink_to(control["change_source_alias"], target_is_directory=True)
    if control.get("change_sysroot"):
        relative = "sysroot/Cargo.toml" if control["change_sysroot"] == "manifest" else "Cargo.lock"
        with (Path(control["sysroot"]) / "lib/rustlib/src/rust/library" / relative).open("a") as changed:
            changed.write("\n# nightly source changed during build\n")
elif tool == "bpf-linker":
    print("bpf-linker 0.10.4")
elif tool == "rustc":
    if args == ["--print", "sysroot"]:
        sysroot = Path(control["sysroot"])
        counter = sysroot / "fixture-query-count"
        count = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(count))
        if count == control.get("change_sysroot_at_query"):
            with (sysroot / "lib/rustlib/src/rust/library/Cargo.lock").open("a") as changed:
                changed.write("\n# source changed between snapshots\n")
        print(sysroot)
    else:
        release = "1.98.1" if Path(sys.argv[0]).parent.name == "1.98.1" else "1.99.1"
        commit = ("58cf8f9c35b355199727627d07ae34a4e2846d67" if release == "1.99.1"
                  else "48a229ceaefd4985c50990b14116b6d856af0985")
        import platform as _platform
        host = {"x86_64": "x86_64-unknown-linux-gnu",
                "aarch64": "aarch64-unknown-linux-gnu"}.get(
                    _platform.machine(), "x86_64-unknown-linux-gnu")
        metadata = f"rustc {release}\nrelease: {release}\ncommit-hash: {commit}\nhost: {host}"
        print(control.get("host_metadata", {}).get(release, metadata))
elif tool == "cargo":
    release = "1.98.1" if Path(sys.argv[0]).parent.name == "1.98.1" else "1.99.1"
    print(f"cargo {release}")
else:
    print("Ubuntu clang version 18.1.8")
