#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""scripts/p11scope-manifest.py: manifests from the symbol tables of a file
and of its debug file, checked against readelf as an independent oracle.
The script's file is read by p11scope itself in a Rust test
(src/discovery/scan/tests/manifest_script.rs).

tests/fixtures/manifest-getter/static_getter_app.c, built without -rdynamic,
is the program with a built-in provider whose getters live only in .symtab.
"""

import hashlib
import importlib.util
import json
import os
import re
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts" / "p11scope-manifest.py"
FIXTURE = ROOT / "tests" / "fixtures" / "manifest-getter" / "static_getter_app.c"


def run(*args):
    return subprocess.run([sys.executable, "-I", "-S", str(HELPER), *map(str, args)],
                          capture_output=True, text=True, check=False)


def readelf(*args):
    return subprocess.run(["readelf", "-W", *args], capture_output=True,
                          text=True, check=True).stdout


def script():
    """The script as a module, for its list of functions."""
    spec = importlib.util.spec_from_file_location("p11scope_manifest_script", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def oracle_offsets(binary):
    """{symbol: {file offsets}} from readelf's symbol and segment tables."""
    values = {}
    for line in readelf("-s", str(binary)).splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[3] == "FUNC" and fields[6] != "UND":
            name = fields[7].split("@")[0]
            if name.startswith(("C_", "NSC_", "FC_")):
                values.setdefault(name, set()).add(int(fields[1], 16))
    segments = []
    for line in readelf("-l", str(binary)).splitlines():
        fields = line.split()
        if fields and fields[0] == "LOAD" and "E" in fields[6:-1]:
            segments.append((int(fields[1], 16), int(fields[2], 16), int(fields[4], 16)))
    out = {}
    for name, addresses in values.items():
        for value in addresses:
            for offset, vaddr, filesz in segments:
                if vaddr <= value < vaddr + filesz:
                    out.setdefault(name, set()).add(value - vaddr + offset)
    return out


LIBRARY = """
#define F(name) __attribute__((visibility("default"), noinline)) int name(void) \
    { static volatile int n; return ++n + __LINE__; }
F(C_GetFunctionList) F(NSC_Initialize) F(FC_Initialize) F(NSC_Sign) F(FC_Sign)
F(NSC_GetInfo) F(NSC_GetInfoV2)
F(C_Verify)
int C_Digest = 7;
static __attribute__((noinline, used)) int C_Login(void) { return 3; }
static __attribute__((noinline, used)) int C_MessageSignInit(void) { return 4; }
static __attribute__((noinline, used)) int C_VerifyV2(void) { return 5; }
int use(void) { return C_Login() + C_MessageSignInit() + C_VerifyV2(); }
"""


def places(document):
    """{function: {file offsets}} over every table of a manifest."""
    found = {}
    for surface in document["surfaces"]:
        for function in surface["functions"]:
            if function["resolution"]["status"] == "resolved":
                found.setdefault(function["name"], set()).add(function["resolution"]["file_offset"])
    return found


def expected_places(binary):
    """The same from readelf: C_, NSC_ and FC_ names are one function, with or
    without the ending V2."""
    out = {}
    for name, offsets in oracle_offsets(binary).items():
        short = name.split("_", 1)[1]
        out.setdefault("C_" + short.removesuffix("V2"), set()).update(offsets)
    return out


class Scratch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("cc", "readelf", "strip", "objcopy"):
            if shutil.which(tool) is None:
                raise RuntimeError(f"{tool} is required for this suite")
        cls.dir = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.dir.name) / "app"
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o",
                        str(cls.binary), str(FIXTURE)], check=True)
        # The shape under test: no PKCS#11 name in the dynamic symbols.
        assert "C_Get" not in readelf("--dyn-syms", str(cls.binary))

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def out(self, name):
        return Path(self.dir.name) / name

    def library(self, name, *flags, source=LIBRARY, identity="sha1"):
        self.out(f"{name}.c").write_text(source)
        path = self.out(name)
        subprocess.run(["cc", "-shared", "-fPIC", "-O1", f"-Wl,--build-id={identity}", *flags, "-o",
                        str(path), str(self.out(f"{name}.c"))], check=True)
        return path

    def written(self, result, target):
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(Path(target).read_text())


class FunctionTests(Scratch):
    def test_every_symbol_is_at_the_oracle_offset_and_the_rest_is_named(self):
        library = self.library("lib.so")
        target = self.out("lib.json")
        result = run(library, "-o", target)
        document = self.written(result, target)
        expected = expected_places(library)
        self.assertEqual(places(document), expected)
        # NSS: two places for one name, and a second form of one. A data
        # symbol is no function.
        self.assertEqual(len(expected["C_Sign"]), 2)
        self.assertEqual(len(expected["C_Verify"]), 2)
        self.assertRegex(result.stderr, r"more than one place: [^\n]*C_Sign \(2\)")
        self.assertNotIn("C_Digest", expected)
        self.assertIn("C_Login", expected)
        self.assertIn("7 of 104 functions found", result.stderr)
        self.assertRegex(result.stderr, r"not found \(no symbol of this name\): [^\n]*C_Digest,")
        surface, = document["surfaces"]
        self.assertEqual(surface["source"], {"kind": "symbols"})
        records = surface["functions"]
        # Every name of the three versions, and one record for each place.
        self.assertEqual(len({f["name"] for f in records}), 104)
        self.assertEqual(len(records), 104 + sum(len(v) - 1 for v in expected.values()))
        missing = next(f for f in records if f["name"] == "C_Digest")
        self.assertEqual(missing["resolution"], {"status": "no_symbol"})
        self.assertNotIn("getters", document)

    def test_a_place_that_cannot_be_used_stays_beside_one_that_can(self):
        # NSC_Sign is a function symbol in the data of the file.
        library = self.library("data.so", source=LIBRARY + """
__asm__(".pushsection .data; .globl NSC_Digest; .type NSC_Digest,@function;"
        "NSC_Digest: .byte 0xc3; .size NSC_Digest,1; .popsection");
int FC_Digest(void) { return 7; }
""")
        target = self.out("data.json")
        result = run(library, "-o", target)
        records = self.written(result, target)["surfaces"][0]["functions"]
        states = [f["resolution"]["status"] for f in records if f["name"] == "C_Digest"]
        self.assertEqual(states, ["resolved", "unusable_file"])
        self.assertRegex(result.stderr, r"cannot use a place \([^)]*not in the code[^)]*\): C_Digest")

    def test_every_name_under_every_prefix_is_written(self):
        functions = script().FUNCTIONS
        self.assertEqual(len(functions), 104)
        source = "".join(
            f'__attribute__((noinline)) int {prefix}{name[2:]}(void) '
            f'{{ static volatile int n; return ++n + {line}; }}\n'
            for line, (prefix, name) in enumerate(
                (p, f) for p in ("C_", "NSC_", "FC_") for f in functions))
        # Loaded at an address that differs from the place in the file.
        library = self.library("all.so", "-Wl,-Ttext-segment=0x200000", source=source)
        target = self.out("all-names.json")
        document = self.written(run(library, "-o", target), target)
        expected = expected_places(library)
        self.assertEqual(sorted(expected), sorted(functions))
        self.assertTrue(all(len(v) == 3 for v in expected.values()))
        self.assertEqual(places(document), expected)
        address = int(re.search(r" ([0-9a-f]+) +\d+ FUNC .* C_Sign$",
                                readelf("-s", str(library)), re.M).group(1), 16)
        self.assertNotIn(address, places(document)["C_Sign"])

    def test_a_debug_file_with_a_wrong_checksum_is_not_used(self):
        # Without build ids only the checksum in the link tells the files apart.
        library = self.library("crc.so", identity="none")
        debug = self.out("crc.so.debug")
        subprocess.run(["objcopy", "--only-keep-debug", library, debug], check=True)
        subprocess.run(["strip", "--strip-all", library], check=True)
        subprocess.run(["objcopy", f"--add-gnu-debuglink={debug}", library], check=True)
        target = self.out("crc.json")
        good = places(self.written(run(library, "-o", target), target))
        self.assertIn("C_Login", good)
        with open(debug, "ab") as stream:
            stream.write(b"changed")
        result = run(library, "-o", target, "--force")
        self.assertIn("another build", result.stderr)
        self.assertNotIn("C_Login", places(self.written(result, target)))

    def test_a_debug_file_that_contradicts_the_exports_is_refused(self):
        same = "0x0123456789abcdef"
        library, _, _ = self.split("moved.so", identity=same)
        other = self.library("moved-other.so", identity=same,
                             source="int first(void) { return 7; }\n" + LIBRARY)
        debug = self.out("moved-other.debug")
        subprocess.run(["objcopy", "--only-keep-debug", other, debug], check=True)
        target = self.out("moved.json")
        result = run(library, "-o", target, "--debug", debug)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("does not export it", result.stderr)
        self.assertFalse(target.exists())

    def test_nothing_that_openssl_cnf_names_is_loaded(self):
        # An OpenSSL "provider" of our own: loading it writes a file. It stands
        # for any library that the system's openssl.cnf names, a PKCS#11 one
        # too. Python's hashlib starts OpenSSL, which reads that file.
        mark = self.out("loaded")
        source = self.out("plug.c")
        source.write_text(
            "#include <fcntl.h>\n#include <unistd.h>\n"
            "__attribute__((constructor)) static void mark(void)\n"
            f'{{ close(open("{mark}", O_CREAT | O_WRONLY, 0644)); }}\n')
        plug = self.out("plug.so")
        subprocess.run(["cc", "-shared", "-fPIC", "-o", plug, source], check=True)
        config = self.out("openssl.cnf")
        config.write_text("openssl_conf = init\n[init]\nproviders = list\n[list]\n"
                          f"plug = one\n[one]\nmodule = {plug}\nactivate = 1\n")
        library = self.library("victim.so")
        hostile = {**os.environ, "OPENSSL_CONF": str(config)}
        # The control: this configuration does reach Python's hashlib.
        subprocess.run([sys.executable, "-I", "-c", "import hashlib"], env=hostile,
                       capture_output=True, check=False)
        self.assertTrue(mark.exists(), "the plug-in was not loaded even by hashlib")
        mark.unlink()
        done = subprocess.run(
            [sys.executable, "-I", "-S", str(HELPER), library, "-o", self.out("m.json")],
            env=hostile, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(mark.exists(), "openssl.cnf made the script load a library")

    def test_it_refuses_to_start_where_a_planted_file_could_be_imported(self):
        folder = self.out("planted")
        folder.mkdir()
        shutil.copy(HELPER, folder / HELPER.name)
        (folder / "json.py").write_text("print('planted')\n")
        result = subprocess.run([sys.executable, str(folder / HELPER.name), "--help"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("python3 -I", result.stderr)
        self.assertNotIn("planted", result.stdout)
        # Without -S the add-ons of the installation run first, and one of them
        # can start OpenSSL before the script can stop it.
        result = subprocess.run([sys.executable, "-I", str(HELPER), "--help"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_files_that_cannot_be_named_or_read_end_without_a_traceback(self):
        short = self.out("short")
        short.write_bytes(b"\x7fELF\x02")
        library = self.library("odd.so")
        other_processor = self.out("mips.so")
        data = bytearray(library.read_bytes())
        data[18:20] = (8).to_bytes(2, "little")
        other_processor.write_bytes(bytes(data))
        name = os.fsdecode(os.fsencode(self.dir.name) + b"/name-\xff.so")
        shutil.copy(library, name)
        for file, says in ((short, "little-endian"), (other_processor, "processor type 8"),
                           (name, "UTF-8")):
            result = subprocess.run(
                [sys.executable, "-I", "-S", str(HELPER), file, "-o", self.out("odd.json")],
                capture_output=True, check=False)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(says.encode(), result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)

    def test_32_bit_library(self):
        library = self.library("lib32.so", "-m32", "-nostdlib")
        target = self.out("lib32.json")
        document = self.written(run(library, "-o", target), target)
        self.assertEqual(places(document), expected_places(library))

    def split(self, name, **build):
        """A stripped library, its debug file and the offsets before stripping."""
        library = self.library(name, **build)
        expected = expected_places(library)
        debug = self.out(f"{name}.debug")
        subprocess.run(["objcopy", "--only-keep-debug", library, debug], check=True)
        subprocess.run(["strip", "--strip-all", library], check=True)
        return library, debug, expected

    def test_a_header_offset_beyond_any_file_ends_with_exit_2(self):
        library = self.library("far.so")
        data = bytearray(library.read_bytes())
        self.assertEqual(data[4], 2)
        data[0x28:0x30] = (2**63).to_bytes(8, "little")  # e_shoff
        broken = self.out("broken.so")
        broken.write_bytes(bytes(data))
        result = run(broken, "-o", self.out("broken.json"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_separate_debug_file_is_found_by_link_and_build_id(self):
        for way in ("given", "link", "build-id"):
            with self.subTest(way):
                library, debug, expected = self.split(f"{way}.so")
                target = self.out(f"{way}.json")
                flags = []
                if way == "given":
                    hidden = self.out(f"{way}.elsewhere")
                    debug.rename(hidden)
                    flags = ["--debug", hidden]
                elif way == "link":
                    subprocess.run(["objcopy", f"--add-gnu-debuglink={debug}", library],
                                   check=True)
                else:
                    identity = re.search(r"Build ID: ([0-9a-f]+)",
                                         readelf("-n", str(library))).group(1)
                    folder = self.out("debug") / ".build-id" / identity[:2]
                    folder.mkdir(parents=True)
                    debug.rename(folder / f"{identity[2:]}.debug")
                    flags = ["--debug-dir", self.out("debug")]
                document = self.written(run(library, "-o", target, *flags), target)
                self.assertEqual(places(document), expected)

    def test_the_debug_file_of_another_build_is_refused(self):
        library, _, _ = self.split("mine.so")
        _, other, _ = self.split_other()
        target = self.out("mine.json")
        result = run(library, "-o", target, "--debug", other)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("not the debug file", result.stderr)
        self.assertFalse(target.exists())

    def split_other(self):
        library = self.library("other.so", source=LIBRARY + "int more(void) { return 1; }\n")
        debug = self.out("other.debug")
        subprocess.run(["objcopy", "--only-keep-debug", library, debug], check=True)
        return library, debug, None

    def test_one_manifest_for_every_file_and_path(self):
        one = self.library("one.so")
        two = self.library("two.so")
        folder = self.out("many")
        result = run("-d", folder, f"{one}:/usr/lib/one.so:/in/container/one.so", two)
        self.assertEqual(result.returncode, 0, result.stderr)
        documents = [json.loads(p.read_text()) for p in sorted(folder.iterdir())]
        self.assertEqual(sorted(d["module_path"] for d in documents),
                         sorted(["/usr/lib/one.so", "/in/container/one.so", str(two.resolve())]))
        for document in documents:
            path = document["module_path"]
            self.assertEqual(document["objects"][0]["path"], path)
            self.assertEqual(document["provenance_objects"][0]["path"], path)
        result = run("-o", self.out("x.json"), one, two)
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_no_input_is_written_over_and_no_file_without_force(self):
        library = self.library("kept.so")
        before = library.read_bytes()
        link = self.out("link-to-kept")
        link.symlink_to(library)
        hard = self.out("hard-kept")
        os.link(library, hard)
        for target in (library, link, hard):
            for force in ([], ["--force"]):
                result = run(library, "-o", target, *force)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("files that are read", result.stderr)
                self.assertEqual(library.read_bytes(), before)
        other = self.out("other.json")
        other.write_text("mine")
        result = run(library, "-o", other)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(other.read_text(), "mine")
        self.assertEqual(run(library, "-o", other, "--force").returncode, 0)
        self.assertEqual(json.loads(other.read_text())["schema"], "p11scope-manifest/6")

    def test_a_file_without_a_function_writes_nothing(self):
        plain = self.library("plain.so", source="int nothing(void) { return 1; }\n")
        library = self.library("good.so")
        folder = self.out("none")
        result = run("-d", folder, library, plain)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(folder.exists())


class GetterTests(Scratch):
    def test_default_writes_every_defined_getter_at_the_oracle_offset(self):
        target = self.out("all.json")
        result = run(self.binary, "-o", target)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(target.read_text())
        self.assertEqual(document["schema"], "p11scope-manifest/6")
        self.assertEqual(document["surfaces"], [])
        self.assertEqual(document["interface_list"], {"status": "absent"})
        self.assertEqual(document["selection_evidence"]["acquisition"], "export_absent")
        got = {g["name"]: {g["resolution"]["file_offset"]} for g in document["getters"]}
        self.assertEqual(set(got), {"C_GetFunctionList", "C_GetInterface",
                                    "C_GetInterfaceList"})
        self.assertEqual(got, oracle_offsets(self.binary))
        for getter in document["getters"]:
            self.assertEqual(getter["resolution"]["status"], "resolved")
            self.assertEqual(getter["resolution"]["object"], 0)

    def test_identity_names_the_exact_file(self):
        target = self.out("identity.json")
        self.assertEqual(run(self.binary, "-o", target).returncode, 0)
        document = json.loads(target.read_text())
        data = self.binary.read_bytes()
        identity = document["objects"][0]["identity"]
        self.assertEqual(identity["sha256"], hashlib.sha256(data).hexdigest())
        build_id = re.search(r"Build ID: ([0-9a-f]+)", readelf("-n", str(self.binary)))
        if build_id:
            self.assertEqual(identity, {"kind": "gnu_build_id", "value": build_id.group(1),
                                        "sha256": identity["sha256"], "reusable": True,
                                        "note": None})
        else:
            self.assertEqual(identity["kind"], "sha256")
        self.assertEqual(document["module_path"], str(self.binary.resolve()))
        self.assertEqual(document["objects"][0]["path"], str(self.binary.resolve()))
        provenance = document["provenance_objects"][0]
        info = os.stat(self.binary)
        self.assertEqual((provenance["device_major"], provenance["device_minor"],
                          provenance["inode"]),
                         (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino))
        self.assertEqual(provenance["identity"], identity)

    def test_stripped_file_has_no_function(self):
        stripped = self.out("stripped")
        subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(self.binary)],
                       check=True)
        target = self.out("stripped.json")
        result = run(stripped, "-o", target)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no PKCS#11 function has a symbol", result.stderr)
        self.assertFalse(target.exists())

    def test_not_an_elf_exits_2(self):
        text = self.out("text")
        text.write_text("not an elf\n")
        result = run(text, "-o", self.out("text.json"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("not an ELF file", result.stderr)

    def test_truncated_elf_exits_2_without_a_traceback(self):
        data = self.binary.read_bytes()
        for cut in (64, len(data) // 2, len(data) - 64):
            truncated = self.out(f"truncated-{cut}")
            truncated.write_bytes(data[:cut])
            result = run(truncated, "-o", self.out(f"truncated-{cut}.json"))
            self.assertIn(result.returncode, (1, 2), result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        # A section header table pointing past the file is an ELF error.
        broken = bytearray(data)
        broken[0x28:0x30] = (len(data) + 4096).to_bytes(8, "little")  # e_shoff
        target = self.out("broken")
        target.write_bytes(bytes(broken))
        result = run(target, "-o", self.out("broken.json"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_two_getters_at_one_address_are_named_once(self):
        source = self.out("alias.c")
        source.write_text(
            "__attribute__((noinline, used)) int C_GetFunctionList(void) { return 0; }\n"
            "int C_GetInterface(void) __attribute__((alias(\"C_GetFunctionList\")));\n"
            "int main(void) { return C_GetInterface(); }\n")
        binary = self.out("alias")
        subprocess.run(["cc", "-O2", "-o", str(binary), str(source)], check=True)
        target = self.out("alias.json")
        document = self.written(run(binary, "-o", target), target)
        self.assertEqual([g["name"] for g in document["getters"]], ["C_GetFunctionList"])

    def test_two_functions_of_one_name_are_both_written(self):
        one = self.out("one.c")
        one.write_text("__attribute__((noinline, used)) static int C_GetFunctionList(void)"
                       " { return 1; }\n"
                       "__attribute__((noinline, used)) static int C_GetInterface(void)"
                       " { return 2; }\n"
                       "int main(void) { return C_GetFunctionList() + C_GetInterface(); }\n")
        two = self.out("two.c")
        two.write_text("__attribute__((noinline, used)) static int C_GetFunctionList(void)"
                       " { return 3; }\n"
                       "int other(void) { return C_GetFunctionList(); }\n")
        binary = self.out("two")
        subprocess.run(["cc", "-O2", "-fno-lto", "-o", str(binary), str(one), str(two)],
                       check=True)
        target = self.out("two.json")
        result = run(binary, "-o", target)
        document = self.written(result, target)
        self.assertIn("C_GetFunctionList (2)", result.stderr)
        got = {}
        for getter in document["getters"]:
            got.setdefault(getter["name"], set()).add(getter["resolution"]["file_offset"])
        self.assertEqual(got, oracle_offsets(binary))
        self.assertEqual(len(got["C_GetFunctionList"]), 2)


def elf64(symbols=(), strings=b"\0", code=0x100, segment=None, sections=(), tables=1):
    """A small ELF64 file with one segment of code and one symbol table.

    `symbols` is [(offset of the name in `strings`, address)], `segment` the
    file size that the program header claims, `sections` more section headers
    (name, type, flags, offset, size) and `tables` how often the header of the
    symbol table stands there."""
    text = 64 + 56
    body = bytearray(b"\xc3" * code)
    table = bytes(24) + b"".join(
        struct.pack("<IBBHQQ", name, 0x12, 0, 1, address, 1) for name, address in symbols)
    at_table = text + len(body)
    at_strings = at_table + len(table)
    names = b"\0.gnu_debuglink\0"
    at_names = at_strings + len(strings)
    at_headers = at_names + len(names)
    headers = [(0, 0, 0, 0, 0, 0, 0),
               (0, 2, 0, at_table, len(table), 2, 24),
               (0, 3, 0, at_strings, len(strings), 0, 0),
               (0, 3, 0, at_names, len(names), 0, 0)]
    headers += [(1 if kind == 1 else 0, kind, flags, offset, size, 0, 0)
                for _, kind, flags, offset, size in sections]
    headers += [headers[1]] * (tables - 1)
    head = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9))
    head += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, at_headers, 0, 64, 56, 1, 64,
                        len(headers), 3)
    size = segment if segment is not None else len(body)
    program = struct.pack("<IIQQQQQQ", 1, 5, text, text, text, size, size, 1)
    out = bytes(head) + program + bytes(body) + table + strings + names
    for name, kind, flags, offset, length, link, entsize in headers:
        out += struct.pack("<IIQQQQIIQQ", name, kind, flags, 0, offset, length, link, 0, 1,
                           entsize)
    return out


C_SIGN = b"\0C_Sign\0"
CODE = 64 + 56  # the address and file offset of the code of `elf64`


class HostileTests(Scratch):
    """A damaged or hostile file costs bounded time and memory, and ends the run
    with one sentence; no manifest and no traceback."""

    def limited(self, file, *args, memory=1500 << 20):
        def limit():
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))

        target = self.out(f"{Path(file).name}.json")
        return subprocess.run(
            [sys.executable, "-I", "-S", str(HELPER), str(file), "-o", str(target), *args],
            capture_output=True, text=True, check=False, timeout=60, preexec_fn=limit), target

    def refused(self, name, data, says, **limits):
        path = self.out(name)
        path.write_bytes(data)
        result, target = self.limited(path, **limits)
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn(says, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(target.exists())

    def test_the_built_file_is_read(self):
        path = self.out("built.so")
        path.write_bytes(elf64([(1, CODE)], C_SIGN))
        result, target = self.limited(path)
        self.assertEqual(places(self.written(result, target)), {"C_Sign": {CODE}})

    def test_a_file_too_large_to_be_a_library(self):
        path = self.out("sparse.so")
        path.write_bytes(elf64([(1, CODE)], C_SIGN))
        os.truncate(path, 6 << 40)
        result, target = self.limited(path)
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn("too large for a library", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(target.exists())

    def test_memory_that_runs_out_ends_with_a_sentence(self):
        path = self.out("big.so")
        path.write_bytes(elf64([(1, CODE)], C_SIGN))
        os.truncate(path, 1 << 30)
        result, target = self.limited(path, memory=400 << 20)
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn("not enough memory", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(target.exists())

    def test_very_long_names_are_passed_over(self):
        # 20,000 symbols, each with a name of almost 4 MB inside one string.
        strings = C_SIGN + b"x" * 4_000_000 + b"\0"
        symbols = [(1, CODE)] + [(len(C_SIGN) + n, CODE + 1) for n in range(20_000)]
        path = self.out("long.so")
        path.write_bytes(elf64(symbols, strings))
        result, target = self.limited(path)
        self.assertEqual(places(self.written(result, target)), {"C_Sign": {CODE}})

    def test_names_that_add_up_to_too_much(self):
        strings = C_SIGN + b"y" * 4096 + b"\0"
        symbols = [(len(C_SIGN) + 3073 + n % 8, CODE) for n in range(300_000)]
        self.refused("total.so", elf64(symbols, strings), "names of its symbols take more than")

    def test_many_symbol_tables(self):
        symbols = [(1, CODE)] * 2000
        self.refused("tables.so", elf64(symbols, C_SIGN, tables=20_000),
                     "more than one symbol table of a kind")

    def test_too_many_symbols_in_one_table(self):
        data = bytearray(elf64([(1, CODE)], C_SIGN))
        # The symbol table now claims the whole of a file of 200 MB.
        headers = struct.unpack_from("<Q", data, 0x28)[0]
        offset = struct.unpack_from("<Q", data, headers + 64 + 24)[0]
        struct.pack_into("<Q", data, headers + 64 + 32, 24 * 8_000_001)
        path = self.out("symbols.so")
        path.write_bytes(data)
        os.truncate(path, offset + 24 * 8_000_001)
        result, target = self.limited(path)
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn("symbols in one table", result.stderr)
        self.assertFalse(target.exists())

    def test_a_place_past_the_end_of_the_file(self):
        self.refused("past.so", elf64([(1, 1 << 30)], C_SIGN, segment=1 << 32),
                     "ends past the end of the file")

    def test_a_name_at_too_many_places(self):
        symbols = [(1, CODE + n) for n in range(100)]
        self.refused("places.so", elf64(symbols, C_SIGN), "more than 64 places")

    def test_notes_without_end(self):
        # 2,000 note sections, each over the same 4 MB of empty notes.
        zeros = 4 << 20
        data = bytearray(elf64([(1, CODE)], C_SIGN, sections=[("", 7, 0, 0, 0)] * 2000))
        headers, count = struct.unpack_from("<Q", data, 0x28)[0], struct.unpack_from("<H", data, 0x3C)[0]
        start = len(data)
        for index in range(4, count):
            struct.pack_into("<QQ", data, headers + 64 * index + 24, start, zeros)
        self.refused("notes.so", bytes(data) + bytes(zeros), "notes")

    def test_a_debug_link_larger_than_a_name_and_a_checksum(self):
        data = elf64([(1, CODE)], C_SIGN, sections=[(".gnu_debuglink", 1, 0, 0, 1 << 12 | 1)])
        self.refused("link.so", data + bytes(8192), "larger than 4096 bytes")

    def test_a_section_past_the_end_and_a_compressed_one(self):
        note = elf64([(1, CODE)], C_SIGN, sections=[("", 7, 0, 64, 1 << 62)])
        self.refused("note-past.so", note, "past the end of the file")
        packed = elf64([(1, CODE)], C_SIGN, sections=[("", 7, 0x800, 64, 12)])
        self.refused("note-packed.so", packed, "is compressed")
        table = bytearray(elf64([(1, CODE)], C_SIGN))
        headers = struct.unpack_from("<Q", table, 0x28)[0]
        struct.pack_into("<Q", table, headers + 64 + 8, 0x800)
        self.refused("table-packed.so", bytes(table), "is compressed")

    def test_header_entries_of_a_wrong_size(self):
        for at, says in ((0x36, "program headers"), (0x3A, "section headers")):
            data = bytearray(elf64([(1, CODE)], C_SIGN))
            struct.pack_into("<H", data, at, 0)
            self.refused("entries.so", bytes(data), says)


class OutputTests(Scratch):
    def test_force_replaces_only_a_file_or_a_link(self):
        library = self.library("force.so")
        folder = self.out("force")
        folder.mkdir()
        pipe = folder / "pipe"
        os.mkfifo(pipe)
        (folder / "dir").mkdir()
        for target in (pipe, folder / "dir"):
            result = run(library, "-o", target, "--force")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("does not replace it", result.stderr)
        self.assertTrue(pipe.is_fifo())
        self.assertEqual(sorted(os.listdir(folder)), ["dir", "pipe"])

    def test_nothing_is_left_when_writing_fails(self):
        library = self.library("full.so")
        folder = self.out("full")
        folder.mkdir()
        (folder / "old.json").write_text("mine")

        def limit():
            resource.setrlimit(resource.RLIMIT_FSIZE, (100, 100))
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

        for target, force in ((folder / "new.json", []), (folder / "old.json", ["--force"])):
            result = subprocess.run(
                [sys.executable, "-I", "-S", str(HELPER), str(library), "-o", str(target), *force],
                capture_output=True, text=True, check=False, preexec_fn=limit)
            self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(os.listdir(folder), ["old.json"])
        self.assertEqual((folder / "old.json").read_text(), "mine")

    def test_a_debug_file_that_was_found_and_cannot_be_used_is_left_out(self):
        for way in ("text", "unreadable"):
            with self.subTest(way):
                library = self.library(f"left-{way}.so")
                debug = self.out(f"left-{way}.debug")
                subprocess.run(["objcopy", "--only-keep-debug", library, debug], check=True)
                subprocess.run(["objcopy", f"--add-gnu-debuglink={debug}", library], check=True)
                if way == "text":
                    debug.write_text("not an ELF file\n")
                else:
                    debug.chmod(0)
                target = self.out(f"left-{way}.json")
                result = run(library, "-o", target)
                self.assertIn(str(debug), result.stderr)
                self.assertIn("this debug file is not used", result.stderr)
                self.assertIn("C_GetFunctionList", places(self.written(result, target)))

    def test_a_folder_name_that_is_no_text(self):
        library = self.library("bytes.so")
        folder = os.fsencode(self.dir.name) + b"/out-\xff"
        result = subprocess.run(
            [sys.executable, "-I", "-S", str(HELPER), str(library), "-d", folder],
            capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertEqual(os.listdir(folder), [b"bytes.so.json"])

    def test_no_control_character_reaches_the_terminal(self):
        library = self.library("term.so", identity="none")
        debug = self.out("term.debug")
        subprocess.run(["objcopy", "--only-keep-debug", library, debug], check=True)
        # The name of the debug file, which the library itself gives.
        odd = self.out("term-\x1b[2J.debug")
        debug.rename(odd)
        subprocess.run(["objcopy", f"--add-gnu-debuglink={odd}", library], check=True)
        with open(odd, "ab") as stream:
            stream.write(b"changed")
        result = run(library, "-o", self.out("term.json"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("\x1b", result.stderr)
        self.assertIn(r"term-\x1b[2J.debug is the debug file of another build", result.stderr)

    def test_a_file_name_with_a_colon(self):
        library = self.library("a:colon.so")
        target = self.out("colon.json")
        for entry, path in ((str(library), str(library.resolve())),
                            (f"{library}:/usr/lib/x.so", "/usr/lib/x.so")):
            result = run(entry, "-o", target, "--force")
            self.assertEqual(self.written(result, target)["module_path"], path)


if __name__ == "__main__":
    unittest.main()
