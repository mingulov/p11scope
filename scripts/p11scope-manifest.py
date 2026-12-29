#!/usr/bin/env -S python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Write p11scope manifests: where the PKCS#11 functions of a library are.

For a library (or a program with a built-in provider) whose symbols or debug
information you have. It only READS files. It never loads or runs the library,
uses no network, needs no root, and imports only the Python standard library.
Read it before you run it.

  p11scope-manifest.py -o lib.json /usr/lib64/pkcs11/libsofthsm2.so
  p11scope-manifest.py -d out ./libfoo.so:/usr/lib/libfoo.so:/opt/app/libfoo.so

Each argument is FILE[:PATH...]. FILE is read here. PATH is where p11scope
will find the same file (default: the full path of FILE). Every PATH gets a
manifest of its own; pass each to p11scope with --manifest. p11scope uses a
manifest only for a file with the same SHA-256, and must be able to open PATH.

A function is taken from the symbol tables of the file and of its separate
debug file (.gnu_debuglink or build id), under its name C_..., NSC_... or
FC_... (NSS). What has no symbol is named on the error output and marked as
not found in the manifest; no place is ever guessed. A file with nothing but
C_GetFunctionList, C_GetInterface or C_GetInterfaceList gets a manifest that
names these, and p11scope reads the tables they return while it runs.

Exit 0: written. 1: a file has no PKCS#11 function, nothing written.
2: wrong use or a file that cannot be read.
"""

import argparse
import hashlib
import json
import os
import stat
import struct
import sys
import zlib

SCHEMA = "p11scope-manifest/5"
# The functions in the order of the PKCS#11 tables: 68 of version 2.x,
# 24 more of 3.0, 12 more of 3.2.
FUNCTIONS = ["C_" + name for name in """
Initialize Finalize GetInfo GetFunctionList GetSlotList GetSlotInfo GetTokenInfo
GetMechanismList GetMechanismInfo InitToken InitPIN SetPIN OpenSession CloseSession
CloseAllSessions GetSessionInfo GetOperationState SetOperationState Login Logout CreateObject
CopyObject DestroyObject GetObjectSize GetAttributeValue SetAttributeValue FindObjectsInit
FindObjects FindObjectsFinal EncryptInit Encrypt EncryptUpdate EncryptFinal DecryptInit
Decrypt DecryptUpdate DecryptFinal DigestInit Digest DigestUpdate DigestKey DigestFinal
SignInit Sign SignUpdate SignFinal SignRecoverInit SignRecover VerifyInit Verify VerifyUpdate
VerifyFinal VerifyRecoverInit VerifyRecover DigestEncryptUpdate DecryptDigestUpdate
SignEncryptUpdate DecryptVerifyUpdate GenerateKey GenerateKeyPair WrapKey UnwrapKey DeriveKey
SeedRandom GenerateRandom GetFunctionStatus CancelFunction WaitForSlotEvent

GetInterfaceList GetInterface LoginUser SessionCancel MessageEncryptInit EncryptMessage
EncryptMessageBegin EncryptMessageNext MessageEncryptFinal MessageDecryptInit DecryptMessage
DecryptMessageBegin DecryptMessageNext MessageDecryptFinal MessageSignInit SignMessage
SignMessageBegin SignMessageNext MessageSignFinal MessageVerifyInit VerifyMessage
VerifyMessageBegin VerifyMessageNext MessageVerifyFinal

EncapsulateKey DecapsulateKey VerifySignatureInit VerifySignature VerifySignatureUpdate
VerifySignatureFinal GetSessionValidationFlags AsyncComplete AsyncGetID AsyncJoin
WrapKeyAuthenticated UnwrapKeyAuthenticated
""".split()]
GETTERS = ("C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface")
# NSS has one set of functions per mode. A name is looked for in this order.
PREFIXES = ("C_", "NSC_", "FC_")
# NSS has a second form of these two, and its 2.x tables hold that one.
SECOND_FORMS = ("C_GetInfo", "C_GetMechanismInfo")

PT_LOAD, PF_X = 1, 1
SHT_SYMTAB, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 7, 8, 11
STT_FUNC, STB_LOCAL, SHN_UNDEF, SHN_ABS = 2, 0, 0, 0xFFF1
NT_GNU_BUILD_ID = 3


class Problem(Exception):
    pass


def read_file(path):
    """The bytes and the stat of a regular file. A pipe or device is refused."""
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Problem(f"{path}: not a regular file")
        return stream.read(), info


class Elf:
    """The few ELF facts that are needed, from bytes that were already read."""

    def __init__(self, path):
        self.path = path
        self.data, self.info = read_file(path)
        if self.data[:4] != b"\x7fELF":
            raise Problem(f"{path}: not an ELF file")
        if self.data[4] not in (1, 2) or self.data[5] != 1:
            raise Problem(f"{path}: only little-endian ELF32 and ELF64 are read")
        self.is64 = self.data[4] == 2
        if self.is64:
            phoff, shoff = self.unpack("<QQ", 0x20)
            phentsize, phnum, shentsize, shnum, shstrndx = self.unpack("<HHHHH", 0x36)
        else:
            phoff, shoff = self.unpack("<II", 0x1C)
            phentsize, phnum, shentsize, shnum, shstrndx = self.unpack("<HHHHH", 0x2A)
        self.segments = []  # (type, flags, offset, address, size in the file)
        for at in (phoff + i * phentsize for i in range(phnum)):
            if self.is64:
                kind, flags, offset, vaddr, _, size = self.unpack("<IIQQQQ", at)
            else:
                kind, offset, vaddr, _, size, _, flags = self.unpack("<IIIIIII", at)
            self.segments.append((kind, flags, offset, vaddr, size))
        layout = "<IIQQQQIIQQ" if self.is64 else "<IIIIIIIIII"
        self.sections = []  # (name, type, offset, size, link, entry size)
        for at in (shoff + i * shentsize for i in range(shnum)):
            name, kind, _, _, offset, size, link, _, _, entsize = self.unpack(layout, at)
            self.sections.append((name, kind, offset, size, link, entsize))
        self.names = self.sections[shstrndx][2] if shstrndx < len(self.sections) else None

    def unpack(self, layout, at):
        try:
            return struct.unpack_from(layout, self.data, at)
        except struct.error:
            raise Problem(f"{self.path}: the file ends in the middle of its ELF data") from None

    def text(self, at):
        end = self.data.find(b"\0", at)
        if at > len(self.data) or end < 0:
            raise Problem(f"{self.path}: a name points outside the file")
        return self.data[at:end].decode("utf-8", "replace")

    def section(self, wanted):
        """The bytes of the section with this name, or None."""
        for name, kind, offset, size, _, _ in self.sections:
            if self.names is not None and kind != SHT_NOBITS and self.text(self.names + name) == wanted:
                return self.data[offset:offset + size]
        return None

    def build_id(self):
        # A debug file keeps its notes in sections; its segments are empty.
        for _, kind, offset, size, _, _ in self.sections:
            at = offset
            while kind == SHT_NOTE and at + 12 <= offset + size:
                namesz, descsz, note = self.unpack("<III", at)
                desc = at + 12 + (namesz + 3 & ~3)
                if note == NT_GNU_BUILD_ID and self.data[at + 12:at + 12 + namesz] == b"GNU\0":
                    return self.data[desc:desc + descsz].hex()
                at = desc + (descsz + 3 & ~3)
        return None

    def symbols(self):
        """(name, address, exported) of every function the file defines."""
        entry = 24 if self.is64 else 16
        for _, kind, offset, size, link, entsize in self.sections:
            if kind not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if entsize != entry or link >= len(self.sections):
                raise Problem(f"{self.path}: a symbol table is damaged")
            strings = self.sections[link][2]
            for at in range(offset, offset + size, entry):
                if self.is64:
                    name, info, _, index, value = self.unpack("<IBBHQ", at)
                else:
                    name, value, _, info, _, index = self.unpack("<IIIBBH", at)
                if index not in (SHN_UNDEF, SHN_ABS) and info & 0xF == STT_FUNC:
                    exported = kind == SHT_DYNSYM and info >> 4 != STB_LOCAL
                    yield self.text(strings + name).split("@")[0], value, exported

    def file_offset(self, address):
        """Where in the file the code at this address is, or None."""
        for kind, flags, offset, start, size in self.segments:
            if kind == PT_LOAD and flags & PF_X and start <= address < start + size:
                return address - start + offset
        return None


def debug_files(elf, given, directories):
    """The separate debug files that belong to exactly this build of `elf`."""
    wanted = elf.build_id()
    link = elf.section(".gnu_debuglink")
    link_name = link.split(b"\0")[0].decode("utf-8", "replace") if link else ""
    crc = struct.unpack("<I", link[-4:])[0] if link and len(link) >= 8 else None
    home = os.path.dirname(os.path.realpath(elf.path))
    candidates = list(given)
    for directory in directories:
        if wanted and len(wanted) > 2:
            candidates.append(os.path.join(directory, ".build-id", wanted[:2], wanted[2:] + ".debug"))
    if link_name and "/" not in link_name:
        candidates.append(os.path.join(home, link_name))
        candidates.append(os.path.join(home, ".debug", link_name))
        candidates += [os.path.join(d, home.lstrip("/"), link_name) for d in directories]
    for path in candidates:
        if path not in given and not os.path.isfile(path):
            continue
        other = Elf(path)
        if os.path.samestat(other.info, elf.info):
            continue
        # With a build id on both sides it decides; else the CRC in the link.
        theirs = other.build_id()
        if wanted and theirs:
            same = wanted == theirs
        else:
            same = crc is not None and zlib.crc32(other.data) == crc
        if same:
            yield other
        elif path not in given:
            print(f"{elf.path}: {path} is the debug file of another build, not used", file=sys.stderr)


def find_places(elf, debug):
    """{function: [file offsets]} and {function: why none was written}."""
    addresses, exported = {}, {}
    for source in [elf, *debug]:
        for symbol, address, is_exported in source.symbols():
            addresses.setdefault(symbol, set()).add(address)
            if is_exported and source is elf:
                exported.setdefault(symbol, set()).add(address)
    places, why = {}, {}
    for function in FUNCTIONS:
        found = []
        symbols = [prefix + function[2:] for prefix in PREFIXES]
        if function in SECOND_FORMS:
            symbols += [prefix + function[2:] + "V2" for prefix in PREFIXES[1:]]
        for symbol in symbols:
            # What the library exports is what an application gets by name.
            values = exported.get(symbol) or addresses.get(symbol, set())
            if len(values) > 1:
                why[function] = f"{symbol} is defined at {len(values)} places"
            elif values:
                offset = elf.file_offset(min(values))
                if offset is None:
                    why[function] = f"{symbol} is not in the code of the file"
                elif offset not in found:
                    found.append(offset)
        if found:
            places[function] = found
        else:
            why.setdefault(function, "no symbol of this name")
    return places, why


def surfaces_for(places, why, path):
    """The tables that hold the places found, in the manifest's form.

    A table has 68, 92 or 104 functions. The first table takes the first place
    of each name. A name with further places (NSS) gets further tables,
    which otherwise repeat the first place."""
    highest = max(FUNCTIONS.index(name) for name in places)
    length = 68 if highest < 68 else 92 if highest < 92 else 104
    path_hex = os.fsencode(path).hex()

    def records(count, which):
        for function in FUNCTIONS[:count]:
            found = places.get(function)
            if found:
                offset = found[which] if which < len(found) else found[0]
                resolution = {"status": "resolved", "object": 0, "file_offset": offset}
            else:
                resolution = {"status": "unusable_file", "reason": why[function], "path_hex": path_hex}
            yield {"name": function, "resolution": resolution}

    def surface(source, version, walk, count, which):
        return {"source": source, "acquisition": {"status": "ok"}, "version": version,
                "walk": {"status": walk}, "functions": list(records(count, which))}

    surfaces = [surface({"kind": "legacy_function_list"}, None, "full", 68, 0)]
    version = {68: None, 92: {"major": 3, "minor": 0}, 104: {"major": 3, "minor": 2}}[length]
    sets = max(len(found) for found in places.values())
    for index, which in enumerate(range(0 if length > 68 else 1, sets)):
        source = {"kind": "interface", "index": index, "raw_name_hex": None, "name_lossy": None,
                  "name_error": "no interface was asked; names are from symbols", "flags": 0,
                  "classification": "corroborated_standard_prefix"}
        surfaces.append(surface(source, version, "known_prefix", length, which))
    return surfaces


def manifest(elf, places, why, path):
    """The manifest of the file `elf` as p11scope finds it at `path`."""
    sha256 = hashlib.sha256(elf.data).hexdigest()
    build_id = elf.build_id()
    identity = {"kind": "gnu_build_id" if build_id and len(build_id) <= 128 else "sha256",
                "value": build_id if build_id and len(build_id) <= 128 else sha256,
                "sha256": sha256, "reusable": True, "note": None}
    surfaces, getters = [], []
    if set(places) - set(GETTERS):
        surfaces = surfaces_for(places, why, path)
    else:
        # Only getters: p11scope reads the tables that they return.
        for name in GETTERS:
            if name in places and all(places[name][0] != g["resolution"]["file_offset"] for g in getters):
                getters.append({"name": name, "resolution": {
                    "status": "resolved", "object": 0, "file_offset": places[name][0]}})
    interfaces = any(s["source"]["kind"] == "interface" for s in surfaces)
    document = {
        "schema": SCHEMA,
        "module_path": path,
        "objects": [{"id": 0, "path": path, "identity": identity}],
        # Which file was read, here. p11scope checks the SHA-256, not these.
        "provenance_objects": [{
            "path": path, "device_major": os.major(elf.info.st_dev),
            "device_minor": os.minor(elf.info.st_dev), "inode": elf.info.st_ino,
            "identity": identity}],
        "interface_list": {"status": "ok" if interfaces else "absent"},
        "surfaces": surfaces,
        "vendor_interfaces": [],
        "alias_groups": [],
        "selection_evidence": {"acquisition": "export_absent", "queries": [],
                               "tables": [], "selection_truncated": False},
    }
    if getters:
        document["getters"] = getters
    return document


def describe(path, places, why):
    """Says on the error output what was found, and by name what was not."""
    print(f"{path}: {len(places)} of {len(FUNCTIONS)} functions found", file=sys.stderr)
    if not set(places) - set(GETTERS):
        print(f"{path}: only {', '.join(places)}; no other function has a symbol. p11scope "
              "will read the tables that these return while it runs.", file=sys.stderr)
        for name in GETTERS:
            if name not in places:
                print(f"{path}: not found ({why[name]}): {name}", file=sys.stderr)
        return
    count = 68 if not any(f in places for f in FUNCTIONS[68:]) else 104
    missing = [f for f in FUNCTIONS[:count] if f not in places]
    for reason in sorted({why[f] for f in missing}):
        names = ", ".join(f for f in missing if why[f] == reason)
        print(f"{path}: not found ({reason}): {names}", file=sys.stderr)


def output_paths(args, documents):
    """Where each manifest goes. Refuses to write over an input, or over any
    file without --force."""
    if args.output:
        if len(documents) != 1:
            raise Problem(f"-o takes one manifest, there are {len(documents)}: use -d DIR")
        return [args.output]
    used, paths = set(), []
    for document in documents:
        base = os.path.basename(document["module_path"])
        name, number = f"{base}.json", 1
        while name in used:
            number += 1
            name = f"{base}-{number}.json"
        used.add(name)
        paths.append(os.path.join(args.directory, name))
    return paths


def check_output(path, inputs, force):
    if not os.path.lexists(path):
        return
    if os.path.exists(path) and any(os.path.samestat(os.stat(path), info) for info in inputs):
        raise Problem(f"{path}: this is one of the files that are read, not written")
    if not force:
        raise Problem(f"{path}: exists already; --force replaces it")


def write(path, document, force):
    text = json.dumps(document, indent=1) + "\n"
    if not force:
        with open(path, "x", encoding="utf-8") as stream:
            stream.write(text)
        return
    # A new file that takes the name: a link there is replaced, not followed.
    temporary = f"{path}.{os.getpid()}.new"
    with open(temporary, "x", encoding="utf-8") as stream:
        stream.write(text)
    os.replace(temporary, path)


def run(args):
    documents, inputs, status = [], [], 0
    given = set(args.debug)
    used = set()
    for entry in args.files:
        file, *seen_at = entry.split(":")
        if any(not os.path.isabs(path) for path in seen_at):
            raise Problem(f"{entry}: the paths after ':' must start with '/'")
        elf = Elf(file)
        debug = list(debug_files(elf, args.debug, args.debug_dir or ["/usr/lib/debug"]))
        used.update(d.path for d in debug if d.path in given)
        inputs += [elf.info] + [d.info for d in debug]
        places, why = find_places(elf, debug)
        if not places:
            print(f"{file}: no PKCS#11 function has a symbol here. A stripped file needs "
                  "its debug file (--debug).", file=sys.stderr)
            status = 1
            continue
        describe(file, places, why)
        for path in seen_at or [os.path.realpath(file)]:
            documents.append(manifest(elf, places, why, path))
    if given - used:
        raise Problem(f"not the debug file of any FILE: {', '.join(sorted(given - used))}")
    if status:
        return status
    paths = output_paths(args, documents)
    for path in paths:
        check_output(path, inputs, args.force)
    if args.directory:
        os.makedirs(args.directory, exist_ok=True)
    for path, document in zip(paths, documents):
        write(path, document, args.force)
        print(f"{path}: manifest for {document['module_path']}")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="+", metavar="FILE[:PATH...]")
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("-o", "--output", help="the one manifest to write")
    where.add_argument("-d", "--directory", help="write one manifest per FILE and PATH here")
    parser.add_argument("--debug", action="append", default=[], help="a separate debug file")
    parser.add_argument("--debug-dir", action="append",
                        help="where debug files are installed (default /usr/lib/debug)")
    parser.add_argument("--force", action="store_true", help="replace existing manifests")
    try:
        return run(parser.parse_args(argv))
    except (Problem, OSError) as problem:
        print(f"p11scope-manifest: {problem}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
