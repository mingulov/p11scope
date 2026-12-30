#!/usr/bin/env -S python3 -I -S
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Write p11scope manifests: where the PKCS#11 functions of a library are.

For a library (or a program with a built-in provider) whose symbols or debug
information you have. It only READS files. It never loads or runs the library,
uses no network, needs no root, and imports only the Python standard library.
Read it before you run it.

  p11scope-manifest.py -o lib.json /usr/lib64/pkcs11/libsofthsm2.so
  p11scope-manifest.py -d out ./libfoo.so:/usr/lib/libfoo.so:/opt/app/libfoo.so

Start it as shown, or with "python3 -I -S": it refuses to run otherwise, so
that no file beside it or among Python's add-ons can be imported.

The file is not trusted: every number it gives is checked against a limit, so
that a damaged or hostile file costs bounded time and memory and ends with a
sentence, never with a partial manifest. A file name with a colon can be given.

Each argument is FILE[:PATH...]. FILE is read here. PATH is where p11scope
will find the same file (default: the full path of FILE). Every PATH gets a
manifest of its own; pass each to p11scope with --manifest. p11scope uses a
manifest only for a file with the same SHA-256, and must be able to open PATH.

A function is taken from the symbol tables of the file and of its separate
debug file (.gnu_debuglink or build id), under its name C_..., NSC_... or
FC_... (NSS), each also with the ending V2. A function can stand at several
places: the one the library exports and another one in its table, which a
program can also call. EVERY such place is written, and the names with more
than one are listed. What has no symbol is named on the error output and marked
as not found in the manifest; no place is ever guessed. A file with nothing but
C_GetFunctionList, C_GetInterface or C_GetInterfaceList gets a manifest that
names these, and p11scope reads the tables they return while it runs.

Exit 0: written. 1: a file has no PKCS#11 function, nothing written.
2: wrong use or a file that cannot be read.
"""

import sys

if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site):
    sys.exit("p11scope-manifest: start it with python3 -I -S, or by its own path, so that "
             "nothing beside it is imported:\n  python3 -I -S p11scope-manifest.py ...")

import os

# hashlib starts OpenSSL, which loads whatever the system's openssl.cnf names, a
# PKCS#11 provider too: point it at an empty file first.
os.environ["OPENSSL_CONF"] = os.devnull

import argparse
import hashlib
import json
import stat
import struct
import zlib

SCHEMA = "p11scope-manifest/6"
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
# NSS has one set of functions per mode.
PREFIXES = ("C_", "NSC_", "FC_")
# Every symbol under which a library can export a getter.
GETTER_SYMBOLS = tuple(prefix + getter[2:] for prefix in PREFIXES for getter in GETTERS)
# Some libraries have a second form of a function (NSS, OpenSC), and a table
# holds that one.
FORMS = ("", "V2")
# The processors p11scope runs on: x86-64, i386 and ARM64.
MACHINES = (62, 3, 183)

# The limits, each far above what a real library has. A file beyond one of
# them ends the run with a sentence.
MAX_FILE = 2 << 30  # bytes of one file that is read
MAX_SYMBOLS = 8_000_000  # entries of one symbol table
MAX_NAME = 1024  # bytes of a name; a longer one is no PKCS#11 name
MAX_NAME_TOTAL = 256 << 20  # bytes of all names of one symbol table
MAX_SEGMENTS = 64  # segments that hold code
MAX_NOTES = 65536  # notes of one file
MAX_BUILD_ID = 64  # bytes of a build ID
MAX_DEBUG_LINK = 4096  # bytes of the section .gnu_debuglink
MAX_PLACES = 64  # places of one function

PT_LOAD, PF_X = 1, 1
SHT_SYMTAB, SHT_NOTE, SHT_NOBITS, SHT_DYNSYM = 2, 7, 8, 11
SHF_COMPRESSED = 0x800
STT_FUNC, STB_LOCAL, SHN_UNDEF, SHN_ABS = 2, 0, 0, 0xFFF1
NT_GNU_BUILD_ID = 3


class Problem(Exception):
    pass


class Contradiction(Problem):
    """A debug file that belongs to another build although it says otherwise."""


def shown(text):
    """`text` for a terminal: a control character or a byte that is no text, which
    can come from the file or from a file name, is shown as an escape."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "backslashreplace").decode()
                   for c in str(text))


def say(text, stream=None):
    print(shown(text), file=stream or sys.stderr)


def read_file(path):
    """The bytes and the stat of a regular file. A pipe or device is refused."""
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Problem(f"{path}: not a regular file")
        if info.st_size > MAX_FILE:
            raise Problem(f"{path}: larger than {MAX_FILE >> 30} GiB, too large for a library")
        data = stream.read(info.st_size + 1)
        if len(data) > info.st_size:
            raise Problem(f"{path}: it grew while it was read")
        return data, info


class Elf:
    """The few ELF facts that are needed, from bytes that were already read."""

    def __init__(self, path):
        self.path = path
        self.data, self.info = read_file(path)
        if self.data[:4] != b"\x7fELF":
            raise Problem(f"{path}: not an ELF file")
        if len(self.data) < 20 or self.data[4] not in (1, 2) or self.data[5] != 1:
            raise Problem(f"{path}: only little-endian ELF32 and ELF64 are read")
        machine = self.unpack("<H", 18)[0]
        if machine not in MACHINES:
            raise Problem(f"{path}: the processor type {machine} is not x86-64, i386 or ARM64")
        self.is64 = self.data[4] == 2
        if self.is64:
            phoff, shoff = self.unpack("<QQ", 0x20)
            phentsize, phnum, shentsize, shnum, shstrndx = self.unpack("<HHHHH", 0x36)
        else:
            phoff, shoff = self.unpack("<II", 0x1C)
            phentsize, phnum, shentsize, shnum, shstrndx = self.unpack("<HHHHH", 0x2A)
        if phnum and phentsize != (56 if self.is64 else 32):
            raise Problem(f"{path}: the program headers have a wrong size")
        if shnum and shentsize != (64 if self.is64 else 40):
            raise Problem(f"{path}: the section headers have a wrong size")
        self.code = []  # (offset, address, size in the file) of the segments with code
        for at in (phoff + i * phentsize for i in range(phnum)):
            if self.is64:
                kind, flags, offset, vaddr, _, size = self.unpack("<IIQQQQ", at)
            else:
                kind, offset, vaddr, _, size, _, flags = self.unpack("<IIIIIII", at)
            if kind == PT_LOAD and flags & PF_X:
                if len(self.code) == MAX_SEGMENTS:
                    raise Problem(f"{path}: more than {MAX_SEGMENTS} segments with code")
                self.code.append((offset, vaddr, size))
        layout = "<IIQQQQIIQQ" if self.is64 else "<IIIIIIIIII"
        self.sections = []  # (name, type, flags, offset, size, link, entry size)
        for at in (shoff + i * shentsize for i in range(shnum)):
            name, kind, flags, _, offset, size, link, _, _, entsize = self.unpack(layout, at)
            self.sections.append((name, kind, flags, offset, size, link, entsize))
        self.names = self.sections[shstrndx][3] if shstrndx < len(self.sections) else None
        kinds = [section[1] for section in self.sections]
        if kinds.count(SHT_SYMTAB) > 1 or kinds.count(SHT_DYNSYM) > 1:
            raise Problem(f"{path}: more than one symbol table of a kind")

    def unpack(self, layout, at):
        try:
            return struct.unpack_from(layout, self.data, at)
        except (struct.error, OverflowError):
            raise Problem(f"{self.path}: the file ends in the middle of its ELF data") from None

    def text(self, at):
        """The name at `at`, or None for one longer than MAX_NAME."""
        if at >= len(self.data):
            raise Problem(f"{self.path}: a name points outside the file")
        end = self.data.find(b"\0", at, at + MAX_NAME + 1)
        if end >= 0:
            return self.data[at:end].decode("utf-8", "replace")
        if at + MAX_NAME < len(self.data):
            return None
        raise Problem(f"{self.path}: a name has no end")

    def contents(self, what, flags, offset, size):
        """The bytes of a section: inside the file and not compressed."""
        if flags & SHF_COMPRESSED:
            raise Problem(f"{self.path}: {what} is compressed, which is not read")
        if offset + size > len(self.data):
            raise Problem(f"{self.path}: {what} ends past the end of the file")
        return offset, size

    def section(self, wanted, limit):
        """The bytes of the section with this name, or None."""
        for name, kind, flags, offset, size, _, _ in self.sections:
            if self.names is not None and kind != SHT_NOBITS and self.text(self.names + name) == wanted:
                if size > limit:
                    raise Problem(f"{self.path}: the section {wanted} is larger than {limit} bytes")
                offset, size = self.contents(f"the section {wanted}", flags, offset, size)
                return self.data[offset:offset + size]
        return None

    def build_id(self):
        # A debug file keeps its notes in sections; its segments are empty.
        notes = 0
        for _, kind, flags, offset, size, _, _ in self.sections:
            if kind != SHT_NOTE:
                continue
            self.contents("a note section", flags, offset, size)
            at = offset
            while at + 12 <= offset + size:
                notes += 1
                if notes > MAX_NOTES:
                    raise Problem(f"{self.path}: more than {MAX_NOTES} notes")
                namesz, descsz, note = self.unpack("<III", at)
                desc = at + 12 + (namesz + 3 & ~3)
                if (note == NT_GNU_BUILD_ID and namesz == 4
                        and self.data[at + 12:at + 16] == b"GNU\0"):
                    if descsz > MAX_BUILD_ID:
                        return None
                    return self.data[desc:desc + descsz].hex()
                at = desc + (descsz + 3 & ~3)
        return None

    def symbols(self):
        """(name, address, exported, global) of every function the file defines."""
        entry = 24 if self.is64 else 16
        for _, kind, flags, offset, size, link, entsize in self.sections:
            if kind not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if entsize != entry or link >= len(self.sections):
                raise Problem(f"{self.path}: a symbol table is damaged")
            self.contents("a symbol table", flags, offset, size)
            if size % entry:
                raise Problem(f"{self.path}: a symbol table is damaged")
            if size // entry > MAX_SYMBOLS:
                raise Problem(f"{self.path}: more than {MAX_SYMBOLS} symbols in one table")
            _, _, string_flags, strings, _, _, _ = self.sections[link]
            if string_flags & SHF_COMPRESSED:
                raise Problem(f"{self.path}: a string table is compressed, which is not read")
            named = 0
            for at in range(offset, offset + size, entry):
                if self.is64:
                    name, info, _, index, value = self.unpack("<IBBHQ", at)
                else:
                    name, value, _, info, _, index = self.unpack("<IIIBBH", at)
                if index not in (SHN_UNDEF, SHN_ABS) and info & 0xF == STT_FUNC:
                    bound = info >> 4 != STB_LOCAL
                    symbol = self.text(strings + name)
                    if symbol is None:
                        continue
                    named += len(symbol)
                    if named > MAX_NAME_TOTAL:
                        raise Problem(f"{self.path}: the names of its symbols take more than "
                                      f"{MAX_NAME_TOTAL >> 20} MiB")
                    yield (symbol.split("@")[0], value,
                           kind == SHT_DYNSYM and bound, bound)

    def file_offset(self, address):
        """Where in the file the code at this address is, or None."""
        for offset, start, size in self.code:
            if start <= address < start + size:
                if offset + size > len(self.data):
                    raise Problem(f"{self.path}: a segment with code ends past the end of the file")
                return address - start + offset
        return None


def debug_files(elf, given, directories):
    """The separate debug files that belong to exactly this build of `elf`."""
    wanted = elf.build_id()
    link = elf.section(".gnu_debuglink", MAX_DEBUG_LINK)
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
    exported = exports_of(elf)
    for path in candidates:
        if path not in given and not os.path.isfile(path):
            continue
        # A file that was found by itself and cannot be read is left out; one
        # that was named stops the run.
        try:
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
                refuse_contradiction(elf, exported, other)
        except Contradiction:
            raise
        except (Problem, OSError) as problem:
            if path in given:
                raise
            say(f"{elf.path}: {problem}; this debug file is not used")
            continue
        if same:
            yield other
        elif path not in given:
            say(f"{elf.path}: {path} is the debug file of another build, not used")


def exports_of(elf):
    """{name: addresses} of the functions that the file exports."""
    exported = {}
    for symbol, address, is_exported, _ in elf.symbols():
        if is_exported:
            exported.setdefault(symbol, set()).add(address)
    return exported


def refuse_contradiction(elf, exported, debug):
    """A debug file that puts an exported function elsewhere is not of this build,
    whatever its build id says: its places cannot be used."""
    theirs = {}
    for symbol, address, _, bound in debug.symbols():
        if bound and symbol in exported:
            theirs.setdefault(symbol, set()).add(address)
    for symbol, addresses in sorted(theirs.items()):
        if addresses.isdisjoint(exported[symbol]):
            raise Contradiction(f"{debug.path}: puts {symbol} where {elf.path} does not export "
                                "it; this debug file is not of this build")


def find_places(elf, debug):
    """{function: [file offsets]} and {function: why a place of it cannot be used}."""
    spellings = {function: [prefix + function[2:] + form for form in FORMS for prefix in PREFIXES]
                 for function in FUNCTIONS}
    wanted = {symbol for symbols in spellings.values() for symbol in symbols}
    addresses, exported = {}, {}
    for source in [elf, *debug]:
        for symbol, address, is_exported, _ in source.symbols():
            if symbol not in wanted:
                continue
            values = addresses.setdefault(symbol, set())
            values.add(address)
            if len(values) > MAX_PLACES:
                raise Problem(f"{source.path}: {symbol} stands at more than {MAX_PLACES} places")
            if is_exported and source is elf:
                exported.setdefault(symbol, set()).add(address)
    places, why = {}, {}
    for function, symbols in spellings.items():
        # Exported first; then what only the symbol or debug tables name.
        values = [value for table in (exported, addresses)
                  for symbol in symbols for value in sorted(table.get(symbol, ()))]
        found = []
        for value in values:
            offset = elf.file_offset(value)
            if offset is None:
                why[function] = "a symbol of this name is not in the code of the file"
            elif offset not in found:
                if len(found) == MAX_PLACES:
                    raise Problem(f"{elf.path}: {function} stands at more than {MAX_PLACES} places")
                found.append(offset)
        if found:
            places[function] = found
    return places, why


def surfaces_for(places, why, path):
    """Every place of every function, as the manifest's surface from symbols.

    It names the 68 functions of version 2.x, and the later ones when one of
    them is there. A name has one record for each of its places."""
    later = any(name in places for name in FUNCTIONS[68:])
    path_hex = os.fsencode(path).hex()
    records = []
    for index, function in enumerate(FUNCTIONS):
        if index >= 68 and not later:
            break
        for offset in places.get(function, ()):
            records.append({"name": function, "resolution": {
                "status": "resolved", "object": 0, "file_offset": offset}})
        if function in why:
            records.append({"name": function, "resolution": {
                "status": "unusable_file", "reason": why[function], "path_hex": path_hex}})
        elif function not in places:
            records.append({"name": function, "resolution": {"status": "no_symbol"}})
    return [{"source": {"kind": "symbols"}, "acquisition": {"status": "ok"}, "version": None,
             "walk": {"status": "full"}, "functions": records}]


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
        taken = set()
        for name in GETTERS:
            for offset in places.get(name, ()):
                if offset not in taken:
                    taken.add(offset)
                    getters.append({"name": name, "resolution": {
                        "status": "resolved", "object": 0, "file_offset": offset}})
    document = {
        "schema": SCHEMA,
        "module_path": path,
        "objects": [{"id": 0, "path": path, "identity": identity}],
        # Which file was read, here. p11scope checks the SHA-256, not these.
        "provenance_objects": [{
            "path": path, "device_major": os.major(elf.info.st_dev),
            "device_minor": os.minor(elf.info.st_dev), "inode": elf.info.st_ino,
            "identity": identity}],
        "interface_list": {"status": "absent"},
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
    """Says on the error output what was found, where a name has more than one
    place, and by name what was not found."""
    say(f"{path}: {len(places)} of {len(FUNCTIONS)} functions found")
    several = [f"{name} ({len(found)})" for name, found in places.items() if len(found) > 1]
    if several:
        say(f"{path}: more than one place: {', '.join(several)}")
    wanted = FUNCTIONS
    if not set(places) - set(GETTERS):
        say(f"{path}: only {', '.join(places)}; no other function has a symbol. p11scope "
            "will read the tables that these return while it runs.")
        wanted = GETTERS
    missing = [f for f in wanted if f not in places]
    absent = ", ".join(f for f in missing if f not in why)
    if absent:
        say(f"{path}: not found (no symbol of this name): {absent}")
    for reason in sorted(set(why.values())):
        names = ", ".join(f for f in why if why[f] == reason)
        say(f"{path}: cannot use a place ({reason}): {names}")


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
    kind = os.lstat(path).st_mode
    if not (stat.S_ISREG(kind) or stat.S_ISLNK(kind)):
        raise Problem(f"{path}: not a file or a link, --force does not replace it")


def create(path, text):
    """A new file with `text`; nothing is left of it when that fails."""
    with open(path, "x", encoding="utf-8") as stream:
        try:
            stream.write(text)
            stream.flush()
        except OSError:
            os.unlink(path)
            raise


def write(path, document, force):
    text = json.dumps(document, indent=1) + "\n"
    if not force:
        create(path, text)
        return
    # A new file that takes the name: a link there is replaced, not followed.
    temporary = f"{path}.{os.getpid()}.new"
    create(temporary, text)
    try:
        os.replace(temporary, path)
    except OSError:
        os.unlink(temporary)
        raise


def split_entry(entry):
    """(FILE, [PATH...]) of an argument. A colon belongs to FILE's name when a
    file of that name is there."""
    if os.path.lexists(entry):
        return entry, []
    for at in (i for i, char in enumerate(entry) if char == ":"):
        if os.path.isfile(entry[:at]):
            return entry[:at], entry[at + 1:].split(":")
    file, *seen_at = entry.split(":")
    return file, seen_at


def run(args):
    documents, inputs, status = [], [], 0
    given = set(args.debug)
    used = set()
    for entry in args.files:
        file, seen_at = split_entry(entry)
        for name in (os.path.realpath(file), *seen_at):
            try:
                name.encode()
            except UnicodeEncodeError:
                raise Problem(f"{entry}: the path is not valid UTF-8, so no manifest "
                              "can name it") from None
        if any(not os.path.isabs(path) for path in seen_at):
            raise Problem(f"{entry}: the paths after ':' must start with '/'")
        elf = Elf(file)
        debug = list(debug_files(elf, args.debug, args.debug_dir or ["/usr/lib/debug"]))
        used.update(d.path for d in debug if d.path in given)
        inputs += [elf.info] + [d.info for d in debug]
        places, why = find_places(elf, debug)
        if not places:
            say(f"{file}: no PKCS#11 function has a symbol here. A stripped file needs "
                "its debug file (--debug).")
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
        say(f"{path}: manifest for {document['module_path']}", sys.stdout)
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
        say(f"p11scope-manifest: {problem}")
        return 2
    except MemoryError:
        say("p11scope-manifest: not enough memory to read a file this large")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
