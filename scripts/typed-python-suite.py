#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Execute one tests/python suite under unittest with typed terminal records.

This is an execution wrapper, not a log scraper. It monkey-patches the
stdlib unittest runner before running the suite as ``__main__``. The outer
runner's suite object is the executable selection proof; terminal outcomes
are recorded by unittest's own result callbacks. Nested unittest runners
(commonly used by mutation-test assertions inside a test) are deliberately
not part of the outer selection. A setUpClass/setUpModule SkipTest marks
its scope's selected tests skipped (branch class_skip/module_skip); a
setUpClass error leaves them not_run and the fragment incomplete.

Usage:
  typed-python-suite.py SUITE FRAGMENT.json [suite-arg ...]
  typed-python-suite.py --list SUITE [suite-arg ...]

The fragment schema is p11scope/python-suite-fragment/v1. ``--list`` prints
the exact unittest ids the outer runner would select, without executing
them; check-known-failing.py uses that executable discovery path rather
than parsing Python source.
"""

import json
import re
import runpy
import sys
import traceback
import unittest
from pathlib import Path

FRAGMENT_SCHEMA = "p11scope/python-suite-fragment/v1"
FAILURE_STATES = {"failed", "error", "unexpected_success", "skipped", "not_run"}


def raw_test_id(test):
    try:
        ident = test.id()
    except Exception:
        ident = test.__class__.__name__
    return ident if isinstance(ident, str) and ident else test.__class__.__name__


def test_identity(test):
    method = getattr(test, "_testMethodName", None)
    if isinstance(method, str) and method:
        return f"{test.__class__.__name__}.{method}"
    parts = raw_test_id(test).split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return parts[0]


def suite_event_name(test):
    ident = raw_test_id(test)
    method = re.match(r"([A-Za-z_]\w*) \(", ident)
    if method is not None:
        return method.group(1)
    return ident.split(".")[-1].split(" ", 1)[0]


def scope_skip(ident):
    """Parse a unittest placeholder skip id into a scope mark, or None.

    Only setUpClass/setUpModule skips mark a scope: their tests never
    ran. tearDown* skips arrive after real outcomes and must not
    override them; unparseable ids fail closed (no marking).
    """
    match = re.fullmatch(r"setUpClass \(([A-Za-z_][\w.]*)\)", ident)
    if match is not None:
        qualified = match.group(1)
        if "." not in qualified:
            return None
        return ("class", qualified)
    match = re.fullmatch(r"setUpModule \(([A-Za-z_][\w.]*)\)", ident)
    if match is not None:
        return ("module", match.group(1))
    return None


def json_copy_typed_signature(value):
    if not isinstance(value, dict) or not value:
        return None
    try:
        copied = json.loads(json.dumps(value))
    except (TypeError, ValueError):
        return None
    return copied if isinstance(copied, dict) and copied else None


def outcome_signature(state, err):
    exception_value = err[1] if err and len(err) > 1 else None
    custom = json_copy_typed_signature(getattr(exception_value, "p11scope_signature", None))
    if custom is not None:
        return custom
    signature = {"branch": state, "oracle": "unittest"}
    if err and err[0]:
        signature["exception"] = err[0].__name__
    return signature


def flatten_suite(test):
    if isinstance(test, unittest.TestSuite):
        for child in test:
            yield from flatten_suite(child)
    else:
        yield test


class Recorder:
    def __init__(self):
        self.selection = []
        self.selection_modules = []
        self.selection_classes = []
        self.events = []
        self.suite_events = []
        self.scope_skips = []
        self.depth = 0
        self.discover_only = False

    def note_selection(self, suite):
        if self.depth != 0:
            return
        for test in flatten_suite(suite):
            self.selection.append(test_identity(test))
            module = getattr(test.__class__, "__module__", "")
            self.selection_modules.append(module if isinstance(module, str) else "")
            qualname = getattr(test.__class__, "__qualname__", "")
            if isinstance(module, str) and isinstance(qualname, str) and module and qualname:
                self.selection_classes.append(f"{module}.{qualname}")
            else:
                self.selection_classes.append("")

    def note(self, test, state, err=None):
        if self.depth != 1:
            return
        signature = None if state == "passed" else outcome_signature(state, err)
        if not isinstance(test, unittest.TestCase):
            self.suite_events.append({"event": suite_event_name(test), "state": state, "signature": signature})
            if state == "skipped":
                mark = scope_skip(raw_test_id(test))
                if mark is not None:
                    self.scope_skips.append(mark)
            return
        self.events.append({"test": test_identity(test), "state": state, "signature": signature})

    def outcomes(self):
        priority = {
            "passed": 0,
            "skipped": 1,
            "unexpected_success": 2,
            "failed": 3,
            "error": 4,
        }
        result = {}
        for event in self.events:
            old = result.get(event["test"])
            if old is None or priority[event["state"]] >= priority[old["state"]]:
                result[event["test"]] = event
        return result


RECORDER = Recorder()
ORIGINAL_RESULT = unittest.TextTestResult
ORIGINAL_RUNNER = unittest.TextTestRunner
ORIGINAL_TEST_PROGRAM = unittest.TestProgram


class RecordingTextTestResult(ORIGINAL_RESULT):
    def addSuccess(self, test):
        RECORDER.note(test, "passed")
        super().addSuccess(test)

    def addFailure(self, test, err):
        RECORDER.note(test, "failed", err)
        super().addFailure(test, err)

    def addError(self, test, err):
        RECORDER.note(test, "error", err)
        super().addError(test, err)

    def addSkip(self, test, reason):
        # A skipped subtest counts against its test method.
        RECORDER.note(getattr(test, "test_case", test), "skipped")
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        # unittest's expected-failure mechanism is the test's own contract;
        # externally it is a passing terminal outcome and needs no ledger row.
        RECORDER.note(test, "passed")
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        RECORDER.note(test, "unexpected_success")
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            RECORDER.note(test, "failed", err)
        super().addSubTest(test, subtest, err)


class RecordingTestProgram(ORIGINAL_TEST_PROGRAM):
    def __init__(self, *args, **kwargs):
        if kwargs.get("testRunner") is None:
            kwargs["testRunner"] = RecordingTextTestRunner
        super().__init__(*args, **kwargs)


class RecordingTextTestRunner(ORIGINAL_RUNNER):
    def __init__(self, *args, **kwargs):
        kwargs["resultclass"] = RecordingTextTestResult
        super().__init__(*args, **kwargs)

    def run(self, test):
        outer = RECORDER.depth == 0
        if outer:
            RECORDER.note_selection(test)
        RECORDER.depth += 1
        try:
            if RECORDER.discover_only:
                result = self._makeResult()
                result.testsRun = 0
                return result
            return super().run(test)
        finally:
            RECORDER.depth -= 1


def install_recorder(discover_only):
    RECORDER.discover_only = discover_only
    unittest.TextTestResult = RecordingTextTestResult
    unittest.TextTestRunner = RecordingTextTestRunner
    # unittest.main is the TestProgram class; a None testRunner argument
    # would otherwise select the unpatched text runner.
    unittest.TestProgram = RecordingTestProgram
    unittest.main = RecordingTestProgram


def execute_suite(suite, arguments, discover_only):
    install_recorder(discover_only)
    suite = suite.resolve()
    old_argv = sys.argv[:]
    old_path = sys.path[:]
    sys.argv = [str(suite), *arguments]
    # python3 -I tests/python/x.py puts the suite directory first. Preserve
    # that execution shape instead of leaking this wrapper's scripts/ path.
    sys.path = [str(suite.parent), *[entry for entry in sys.path if entry != str(Path(__file__).parent)]]
    code = 0
    error = None
    try:
        runpy.run_path(str(suite), run_name="__main__")
    except SystemExit as exc:
        if exc.code is None:
            code = 0
        elif isinstance(exc.code, int):
            code = exc.code
        else:
            print(exc.code, file=sys.stderr)
            code = 1
    except BaseException as exc:  # the suite itself would print this traceback
        code = 1
        error = exc
        traceback.print_exception(type(exc), exc, exc.__traceback__)
    finally:
        sys.argv = old_argv
        sys.path = old_path
    return code, error


def fragment(path, invocation, process_exit):
    outcomes = RECORDER.outcomes()
    skipped_modules = {name for scope, name in RECORDER.scope_skips if scope == "module"}
    skipped_classes = {name for scope, name in RECORDER.scope_skips if scope == "class"}
    rows = []
    complete = True
    for index, test in enumerate(RECORDER.selection):
        event = outcomes.get(test)
        if event is None:
            module = RECORDER.selection_modules[index] if index < len(RECORDER.selection_modules) else ""
            qualified = RECORDER.selection_classes[index] if index < len(RECORDER.selection_classes) else ""
            if module in skipped_modules:
                event = {
                    "test": test,
                    "state": "skipped",
                    "signature": {"branch": "module_skip", "oracle": "unittest"},
                }
            elif qualified in skipped_classes:
                event = {
                    "test": test,
                    "state": "skipped",
                    "signature": {"branch": "class_skip", "oracle": "unittest"},
                }
            else:
                complete = False
                event = {
                    "test": test,
                    "state": "not_run",
                    "signature": {"branch": "not_run", "oracle": "unittest"},
                }
        rows.append(event)
    if not RECORDER.selection:
        complete = False
    return {
        "schema": FRAGMENT_SCHEMA,
        "path": path,
        "invocation": invocation,
        "process_exit": process_exit,
        "complete": complete,
        "selection": [{"test": test} for test in RECORDER.selection],
        "results": rows,
        "suite_events": RECORDER.suite_events,
    }


def write_fragment(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def main(argv):
    if len(argv) >= 2 and argv[0] == "--list":
        suite = Path(argv[1])
        arguments = argv[2:]
        code, _error = execute_suite(suite, arguments, discover_only=True)
        payload = {
            "path": str(suite),
            "invocation": arguments,
            "tests": RECORDER.selection,
            "process_exit": code,
        }
        print(json.dumps(payload, sort_keys=True))
        # unittest 3.13+ uses exit 5 for "no tests run" in the dummy
        # discovery result; the outer selection itself is the discovery proof.
        return 0 if RECORDER.selection else 1
    if len(argv) < 2:
        print("usage: typed-python-suite.py SUITE FRAGMENT.json [suite-arg ...]", file=sys.stderr)
        return 2
    suite = Path(argv[0])
    output = Path(argv[1])
    arguments = argv[2:]
    code, _error = execute_suite(suite, arguments, discover_only=False)
    recorded_arguments = arguments[:-1] if arguments and arguments[-1] == "-v" else arguments
    write_fragment(output, fragment(str(suite), recorded_arguments, code))
    return code


def entry(argv):
    """CLI entry point: every operational failure is a typed refusal, never a traceback."""
    try:
        return main(argv)
    except (OSError, RecursionError, TypeError, ValueError, KeyError, UnicodeError) as exc:
        print(f"typed-python-suite: internal refusal: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
