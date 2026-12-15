#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The single judge for the privileged lib-test runner verdicts.

Bash records raw tool outputs (stdout file, stderr file, rc file) and never
inspects them; this module reads those files and decides. Every judgment
writes one JSON record (schema ``privileged-verdict/v1``), prints relay
lines, and exits with the decided code:

- 0: judged (an expected outcome, including FAIL/XFAIL of a cell);
- 1: judged negatively (drift, count mismatch, failed campaign);
- 2: refused (anything unexpected: tool outside its allowed statuses,
  malformed output, unreadable records);
- 64: usage-class refusal (currently only the root gate).

stdlib only; always run as ``python3 -I``.
"""

import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA = "privileged-verdict/v1"

PROG_DEFAULT = "run-privileged-lib-tests.sh"

# libtest terse --list lines look like "full::path: test". The name is
# everything before the final ": test" marker.
TERSE_SUFFIX = ": test"

# Strict success shape of one --exact cell line, byte-mirrored from the
# runner this module replaces.
OK_RESULT_RE = re.compile(
    r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
    r"[0-9]+ filtered out; finished in [0-9]+\.[0-9]{2}s$"
)

RUN_STAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


class Refusal(Exception):
    """An unexpected input that must refuse loudly (exit 2)."""


def read_record(path, what):
    """Read one record file as bytes; refusal when it cannot be read."""
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as exc:
        raise Refusal(f"cannot read {what}: {path}: {exc.strerror or exc}")


def parse_rc(raw, what):
    """A record rc file holds one decimal status; anything else refuses."""
    text = raw.decode("ascii", errors="strict") if isinstance(raw, bytes) else raw
    if not re.fullmatch(r"[0-9]+\n?", text):
        raise Refusal(f"cannot read {what}: not a status record")
    return int(text)


NONCE_ENV = "PRIVILEGED_VERDICT_NONCE"


def check_record_nonce(rc_path, what):
    """The stamp bash wrote beside the status must match this run.

    A record copied from an earlier run (or written by anything but
    this run's recorder) refuses instead of judging stale bytes.
    """
    expected = os.environ.get(NONCE_ENV, "")
    if expected == "":
        raise Refusal("refused: verdict nonce not provided")
    try:
        with open(rc_path + ".nonce", "r", encoding="utf-8") as handle:
            stamped = handle.read()
    except OSError:
        raise Refusal(f"cannot read record nonce: {rc_path}.nonce")
    if stamped != expected:
        raise Refusal(f"refused: record nonce mismatch for {what}")


def read_status_record(rc_path, what):
    """A nonce-verified status record, parsed strictly."""
    raw = read_record(rc_path, f"{what} status")
    check_record_nonce(rc_path, what)
    return parse_rc(raw, f"{what} status")


def tool_record(stdout_path, stderr_path, rc_path, what):
    """The three files bash recorded for one tool invocation."""
    rc = read_status_record(rc_path, what)
    return (
        read_record(stdout_path, f"{what} stdout"),
        read_record(stderr_path, f"{what} stderr"),
        rc,
    )


def decode_log(raw):
    """Tool text for matching and relay; never raises on odd bytes."""
    return raw.decode("utf-8", errors="replace")


def parse_decimal(text, what):
    """Strict decimal choke point; refusal on anything else."""
    if text == "" or not all("0" <= ch <= "9" for ch in text):
        raise Refusal(f"refused: non-decimal {what}: [{text}]")
    return int(text)


def parse_terse(raw):
    """Strict-parse one `--list --format terse` capture.

    Returns the member names in listing order with duplicates preserved
    (callers that count must see the raw multiplicity). Blank lines are
    skipped as libtest framing; any other malformed line refuses.
    """
    names = []
    for line in decode_log(raw).splitlines():
        if line.strip() == "":
            continue
        if not line.endswith(TERSE_SUFFIX):
            raise Refusal(f"malformed ignored-test listing line: [{line[:120]}]")
        name = line[: -len(TERSE_SUFFIX)]
        if name == "" or name != name.strip() or not name.isprintable():
            raise Refusal(f"malformed ignored-test listing line: [{line[:120]}]")
        names.append(name)
    return names


def csorted(names):
    """Byte-order sort: identical to LC_ALL=C sort for every input."""
    return sorted(names, key=lambda name: name.encode("utf-8"))


def read_names_file(path, what):
    """One serialized curated array: verbatim lines, empties preserved."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise Refusal(f"cannot read {what}: {path}: {exc.strerror or exc}")
    if text == "":
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def load_counters(path):
    """The campaign counters file; missing or corrupt refuses."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return {"pass": 0, "fail": 0, "skipped": 0, "xfail": 0, "xpass": 0}
    except (OSError, ValueError) as exc:
        raise Refusal(f"cannot read campaign counters: {path}: {exc}")
    if (
        not isinstance(data, dict)
        or sorted(data) != ["fail", "pass", "skipped", "xfail", "xpass"]
        or not all(isinstance(data[key], int) and data[key] >= 0 for key in data)
    ):
        raise Refusal(f"cannot read campaign counters: {path}: malformed")
    return data


def store_counters(path, counters):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(counters, handle, sort_keys=True)
            handle.write("\n")
    except OSError as exc:
        raise Refusal(f"cannot write campaign counters: {path}: {exc.strerror or exc}")


class Judge:
    """One judgment: relay lines, an optional JSON record, an exit code."""

    def __init__(self, name, prog, record_path=None, tee_path=None):
        self.name = name
        self.prog = prog
        self.record_path = record_path
        self.tee_path = tee_path
        self.stdout_lines = []
        self.stderr_lines = []
        self.raw_stdout = []
        self.raw_stderr = []

    def say(self, line):
        self.stdout_lines.append(line)

    def warn(self, line):
        self.stderr_lines.append(line)

    def relay(self, raw):
        self.raw_stdout.append(raw)

    def relay_err(self, raw):
        self.raw_stderr.append(raw)

    def finish(self, decision, exit_code, reason, data=None):
        record = {
            "schema": SCHEMA,
            "judgment": self.name,
            "decision": decision,
            "exit_code": exit_code,
            "reason": reason,
            "relay_stdout": list(self.stdout_lines),
            "relay_stderr": list(self.stderr_lines),
            "data": dict(data or {}),
        }
        if self.record_path is not None:
            try:
                with open(self.record_path, "w", encoding="utf-8") as handle:
                    json.dump(record, handle, indent=2, sort_keys=True)
                    handle.write("\n")
            except OSError as exc:
                raise Refusal(
                    f"cannot write verdict record: "
                    f"{self.record_path}: {exc.strerror or exc}"
                )
        # Composed lines first, then byte-exact relays (checker output);
        # raw relays never gain a newline here, matching a direct run.
        payload = b"".join(line.encode("utf-8") + b"\n" for line in self.stdout_lines)
        payload += b"".join(self.raw_stdout)
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        payload = b"".join(line.encode("utf-8") + b"\n" for line in self.stderr_lines)
        payload += b"".join(self.raw_stderr)
        sys.stderr.buffer.write(payload)
        sys.stderr.buffer.flush()
        if self.tee_path is not None:
            try:
                with open(self.tee_path, "a", encoding="utf-8") as handle:
                    for line in self.stdout_lines:
                        handle.write(line + "\n")
            except OSError as exc:
                raise Refusal(
                    f"cannot append results: {self.tee_path}: {exc.strerror or exc}"
                )
        return exit_code


HASH_RECORD_RE = re.compile(r"([0-9a-f]{64})  (.+)\n?")


def verify_terse_subject(args):
    """The listing record must be for the binary asked about, hashed now.

    The hash record is exactly one sha256sum text-mode line,
    '<64hex>  <path>', naming the asked-about binary. Anything else
    (extra lines, short/uppercase hex, missing or different path,
    GNU's escaped-filename form) refuses: callers pass the identical
    path string they hashed, so only exact equality is accepted.
    """
    hash_out, _hash_err, hash_rc = tool_record(
        args.hash_stdout, args.hash_stderr, args.hash_rc, f"hashing {args.tool}"
    )
    if hash_rc != 0:
        raise Refusal(f"refused: cannot hash {args.tool}: sha256sum rc={hash_rc}")
    match = HASH_RECORD_RE.fullmatch(decode_log(hash_out))
    if match is None:
        raise Refusal(f"refused: malformed hash record for {args.tool}")
    digest, recorded_path = match.group(1), match.group(2)
    try:
        with open(args.tool, "rb") as handle:
            fresh = hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        raise Refusal(f"refused: cannot re-read {args.tool}")
    if fresh != digest or recorded_path != args.tool:
        raise Refusal(f"refused: terse record does not match {args.tool}")


def judge_probe_membership(args, judge):
    """0/1/2 membership of one name in a recorded terse listing."""
    stdout_raw, stderr_raw, rc = tool_record(
        args.terse_stdout, args.terse_stderr, args.terse_rc, f"listing {args.tool}"
    )
    if rc != 0:
        detail = decode_log(stderr_raw).strip()
        message = (
            f"membership probe failed for {args.member}: cannot list ignored tests"
        )
        if detail:
            message += f": {detail}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        verify_terse_subject(args)
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    try:
        names = parse_terse(stdout_raw)
    except Refusal:
        message = (
            f"membership probe failed for {args.member}: "
            f"cannot parse ignored-test listing"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    if args.member in names:
        return judge.finish("present", 0, f"{args.member} is listed")
    return judge.finish("absent", 1, f"{args.member} is not listed")


def parse_array_args(pairs):
    arrays = {}
    for pair in pairs:
        if "=" not in pair:
            raise Refusal(f"malformed --array (want NAME=PATH): [{pair[:80]}]")
        name, path = pair.split("=", 1)
        if name in arrays:
            raise Refusal(f"duplicate --array: [{name}]")
        arrays[name] = read_names_file(path, f"curated {name}")
    return arrays


CURATION_ARRAYS = (
    "DEFAULT_TESTS",
    "ALTERNATIVE_TESTS",
    "LONG_TESTS",
    "BTRFS_TESTS",
    "OVERLAY_TESTS",
    "EXPECTED_FAILURE_TESTS",
    "KNOWN_FAILING_TYPED_TESTS",
    "SKIP_TESTS",
)

PROOF_PREFIX = "attach::image_bank_proof::tests::privileged_image_bank_"


def judge_verify_curation(args, judge):
    """Exact-cover curation judgment; every negative exits 1."""
    arrays = parse_array_args(args.array)
    for name in CURATION_ARRAYS:
        if name not in arrays:
            raise Refusal(f"curated {name} was not provided")
    for name in CURATION_ARRAYS:
        for member in arrays[name]:
            if member == "":
                message = f"curation refused: empty member in {name}"
                judge.warn(f"{judge.prog}: {message}")
                return judge.finish("refused", 2, message)
    stdout_raw, _stderr_raw, rc = tool_record(
        args.terse_stdout, args.terse_stderr, args.terse_rc, f"listing {args.tool}"
    )
    if rc != 0:
        message = (
            f"curation comparison refused: cannot list ignored tests in {args.tool}"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        verify_terse_subject(args)
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    try:
        listed = parse_terse(stdout_raw)
    except Refusal:
        message = (
            "curation comparison refused: cannot parse "
            f"ignored-test listing in {args.tool}"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    names = set(listed)
    proof_present = any(name.startswith(PROOF_PREFIX) for name in names)
    curated = set()
    for name in CURATION_ARRAYS:
        curated.update(arrays[name])
    missing_bin = csorted(curated - names)
    missing_cur = csorted(names - curated)
    alternatives = arrays["ALTERNATIVE_TESTS"]
    alt_present = sum(1 for name in alternatives if name in names)
    if alt_present != 1:
        message = (
            f"curation refused: {alt_present} of {len(alternatives)} "
            f"feature alternatives present in {args.tool} "
            f"(need exactly 1)"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 1, message)
    proof_names = set(read_names_file(args.proof_names, "proof names"))
    proof_curated = set(arrays["SKIP_TESTS"]) & proof_names
    wide_only = set(read_names_file(args.wide_only, "wide-only names"))
    # x86_64-only curated members (cfg(target_arch = "x86_64") cells):
    # absent from a non-x86_64 binary by construction, so the runner
    # passes its host arch and exactly those names are tolerated there.
    # On an x86_64 host the same absence is drift, never tolerated.
    x86_only = set()
    if getattr(args, "x86_only", None):
        x86_only = set(read_names_file(args.x86_only, "x86_64-only names"))
    host_arch = getattr(args, "host_arch", "x86_64") or "x86_64"
    rest = []
    for name in missing_bin:
        if name == "":
            continue
        if not proof_present and name in proof_curated:
            continue
        if args.flavor == "full512" and name in wide_only:
            continue
        if name in alternatives and alt_present == 1:
            continue
        if host_arch != "x86_64" and name in x86_only:
            continue
        rest.append(name)
    missing_bin = rest
    present_wide = []
    if args.flavor == "full512":
        present_wide = csorted(name for name in wide_only if name in names)
    if missing_bin or missing_cur or present_wide:
        judge.warn(f"{judge.prog}: curation drift against {args.tool}")
        if missing_bin:
            judge.warn("curated but absent from the binary (renamed/removed?):")
            for name in missing_bin:
                judge.warn(f"  {name}")
        if missing_cur:
            judge.warn("ignored in the binary but not curated (new test?):")
            for name in missing_cur:
                judge.warn(f"  {name}")
        if present_wide:
            judge.warn(
                f"FULL-512 binary {args.tool} unexpectedly contains "
                f"wide-only cells (expected absent):"
            )
            for name in present_wide:
                judge.warn(f"  {name}")
        return judge.finish(
            "drift",
            1,
            "curation drift",
            {
                "missing_bin": missing_bin,
                "missing_curated": missing_cur,
                "present_wide": present_wide,
            },
        )
    if len(proof_curated) != 14:
        message = "all 14 private image-proof names must remain static SKIPs"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    if not proof_present:
        judge.say(
            f"{judge.prog}: private image-bank proof group not built "
            f"(0/14 present; no proof positive)"
        )
    if args.verify_label == "default":
        judge.say(f"verify: curation matches the binary ({len(names)} tests)")
    elif args.verify_label == "full512":
        judge.say(f"verify: full-512 curation matches the binary ({len(names)} tests)")
    return judge.finish(
        "verified", 0, "curation matches the binary", {"tests": len(names)}
    )


def judge_verify_wide_curation(args, judge):
    """Wide-detailed exact-count judgment over the raw listing."""
    members = read_names_file(args.members, "wide-detailed members")
    stdout_raw, _stderr_raw, rc = tool_record(
        args.terse_stdout, args.terse_stderr, args.terse_rc, f"listing {args.tool}"
    )
    if rc != 0:
        message = f"cannot list ignored tests in {args.tool}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        verify_terse_subject(args)
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    try:
        listed = parse_terse(stdout_raw)
    except Refusal:
        message = f"cannot parse ignored-test listing in {args.tool}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    missing = csorted(name for name in members if listed.count(name) == 0)
    multi = csorted(name for name in members if listed.count(name) > 1)
    if missing or multi:
        judge.warn(
            f"{judge.prog}: wide-detailed-2112 curation refused against {args.tool}"
        )
        if missing:
            judge.warn(
                "curated but absent from the binary (a "
                "--no-default-features build lacks these; rebuild "
                "with default features):"
            )
            for name in missing:
                judge.warn(f"  {name}")
        if multi:
            judge.warn("selected more than one test (duplicated listing?):")
            for name in multi:
                judge.warn(f"  {name}")
        return judge.finish(
            "refused",
            1,
            "wide-detailed curation refused",
            {"missing": missing, "multi": multi},
        )
    if args.verify_label == "wide":
        judge.say(
            f"verify: wide-detailed-2112 curation matches the binary "
            f"({args.total} tests)"
        )
    return judge.finish(
        "verified", 0, "wide-detailed curation matches", {"members": len(members)}
    )


def split_candidates(raw):
    """Strict NUL-separated candidate records; refuses a torn stream."""
    if raw == b"":
        return []
    if not raw.endswith(b"\0"):
        raise Refusal("torn candidate stream: no trailing NUL")
    records = raw.split(b"\0")[:-1]
    if any(record == b"" for record in records):
        raise Refusal("torn candidate stream: empty record")
    return records


def write_decision(path, token):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
    except OSError as exc:
        raise Refusal(f"cannot write verdict decision: {path}: {exc.strerror or exc}")


def write_reason(path, reason):
    try:
        with open(path, "wb") as handle:
            handle.write(reason)
    except OSError as exc:
        raise Refusal(f"cannot write verdict reason: {path}: {exc.strerror or exc}")


def judge_resolve_integration_binary(args, judge):
    """Exactly one binary per stem; tool failures refuse (exit 2)."""
    raw_out, raw_err, raw_rc = tool_record(
        args.raw_stdout, args.raw_stderr, args.raw_rc, f"discovering {args.stem}-*"
    )
    _sorted_out, sort_err, sort_rc = tool_record(
        args.sorted_stdout, args.sorted_stderr, args.sorted_rc, f"sorting {args.stem}-*"
    )
    detail = decode_log(raw_err).strip()
    if raw_rc != 0:
        message = (
            f"candidate discovery failed for {args.stem}-* in {args.depsdir}: {detail}"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    detail = decode_log(sort_err).strip()
    if sort_rc != 0:
        message = f"candidate sort failed for {args.stem}-* in {args.depsdir}: {detail}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        with open(args.sorted_path, "rb") as handle:
            records = split_candidates(handle.read())
    except OSError:
        message = (
            f"candidate discovery failed for {args.stem}-* in "
            f"{args.depsdir}: cannot read sorted candidates"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    except Refusal as exc:
        message = (
            f"candidate discovery failed for {args.stem}-* in {args.depsdir}: {exc}"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        raw_records = split_candidates(raw_out)
    except Refusal:
        message = (
            f"candidate discovery failed for {args.stem}-* in "
            f"{args.depsdir}: torn raw candidate stream"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    if sorted(raw_records) != sorted(records):
        message = (
            f"candidate sort mismatch for {args.stem}-* in {args.depsdir}: "
            f"sorted store does not match discovery"
        )
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    if len(records) == 0:
        line = f"{args.entry} :: no test binary {args.stem}-* in {args.depsdir}"
        write_decision(args.decision, "none")
        write_reason(args.reason_file, (line + "\n").encode("utf-8"))
        return judge.finish("none", 0, line)
    if len(records) != 1:
        line = (
            f"{args.entry} :: more than one test binary matches "
            f"{args.stem}-* in {args.depsdir} (stale rebuild?)"
        )
        write_decision(args.decision, "many")
        write_reason(args.reason_file, (line + "\n").encode("utf-8"))
        return judge.finish("many", 0, line)
    write_decision(args.decision, "one")
    write_reason(args.reason_file, records[0] + b"\n")
    return judge.finish("one", 0, "exactly one candidate", {"candidates": 1})


def judge_count_integration_selects(args, judge):
    """One entry selects exactly one ignored test in its binary."""
    stdout_raw, _stderr_raw, rc = tool_record(
        args.terse_stdout, args.terse_stderr, args.terse_rc, f"listing {args.tool}"
    )
    if rc != 0:
        message = f"cannot list ignored tests in {args.tool} for {args.entry}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        verify_terse_subject(args)
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    try:
        listed = parse_terse(stdout_raw)
    except Refusal:
        message = f"cannot parse ignored-test listing in {args.tool} for {args.entry}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    count = listed.count(args.path)
    if count != 1:
        line = (
            f"{args.entry} :: selects {count} tests in {args.tool} (expected exactly 1)"
        )
        write_decision(args.decision, "failed")
        write_reason(args.reason_file, (line + "\n").encode("utf-8"))
        return judge.finish("failed", 0, line, {"count": count})
    write_decision(args.decision, "ok")
    write_reason(args.reason_file, b"")
    return judge.finish("ok", 0, "exactly one selected", {"count": 1})


def judge_integration(args, judge):
    """The integration footer: verify line or the refusal block."""
    try:
        with open(args.failures, "r", encoding="utf-8") as handle:
            failed = [line for line in handle.read().splitlines() if line != ""]
    except OSError as exc:
        raise Refusal(
            f"cannot read integration failures: {args.failures}: {exc.strerror or exc}"
        )
    if failed:
        judge.warn(f"{judge.prog}: integration curation refused against {args.depsdir}")
        for line in failed:
            judge.warn(f"  {line}")
        return judge.finish(
            "refused", 1, "integration curation refused", {"failed": failed}
        )
    judge.say(
        f"verify: integration curation selects exactly one test per "
        f"entry ({args.total} entries)"
    )
    return judge.finish(
        "verified", 0, "integration curation verified", {"entries": args.total}
    )


HELPER_ARTIFACTS = {
    "counter": (
        "counter-bank-provider.so",
        "counter-bank-driver",
        "counter-bank-growth-provider.so",
        "counter-bank-growth-driver",
    ),
}


def last_log_line(raw):
    lines = decode_log(raw).splitlines()
    return lines[-1] if lines else ""


def judge_helper(args, judge):
    """Fixture-helper contract: 0 builds, 77 skips with a reason."""
    stdout_raw, _stderr_raw, rc = tool_record(
        args.log_stdout,
        args.log_stderr,
        args.log_rc,
        f"building {args.helper} fixtures",
    )
    log_text = decode_log(stdout_raw)
    if rc == 77:
        if args.helper == "counter":
            reason = (
                f"cc cannot build the counter fixtures ({last_log_line(stdout_raw)})"
            )
        elif args.helper == "wrap":
            reason = (
                "cc or python3 cannot build the wrap fixtures "
                f"({last_log_line(stdout_raw)})"
            )
        else:
            stderr_raw = read_record(args.log_stderr, f"{args.helper} diagnostics")
            reason = f"btrfs unavailable: {decode_log(stderr_raw).strip()}"
        write_decision(args.decision, "skip")
        write_reason(args.reason_file, (reason + "\n").encode("utf-8"))
        return judge.finish("skip", 0, reason)
    if rc != 0:
        if args.helper == "btrfs":
            message = f"btrfs setup failed, see {args.log_stderr}"
        else:
            message = f"{args.helper} fixture build failed, see {args.log_stdout}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("failed", 1, message)
    if args.helper == "counter":
        for fixture in HELPER_ARTIFACTS["counter"]:
            path = os.path.join(args.outdir, "counter-fixtures", fixture)
            if not os.path.isfile(path):
                message = f"fixture build reported success but {fixture} is missing"
                judge.warn(f"{judge.prog}: {message}")
                return judge.finish("failed", 1, message)
    elif args.helper == "wrap":
        workload = os.path.join(args.outdir, "wrap-fixtures", "workload")
        if not (os.path.isfile(workload) and os.access(workload, os.X_OK)):
            message = "fixture build reported success but workload is missing"
            judge.warn(f"{judge.prog}: {message}")
            return judge.finish("failed", 1, message)
    else:
        mounted = log_text.rstrip("\n")
        if mounted != args.expected_path:
            message = f"btrfs helper mounted an unexpected path: {mounted}"
            judge.warn(f"{judge.prog}: {message}")
            return judge.finish("failed", 1, message)
    write_decision(args.decision, "ok")
    write_reason(args.reason_file, b"")
    return judge.finish("ok", 0, f"{args.helper} fixtures ready")


def judge_preflight(args, judge):
    """Availability probes: ok, or unavailable with the naming reason."""

    def record(name):
        rc_path = getattr(args, f"{name}_rc", None)
        if rc_path is None:
            raise Refusal(f"missing {args.kind} {name} record")
        _out, _err, rc = tool_record(
            "/dev/null", "/dev/null", rc_path, f"{args.kind} {name}"
        )
        return rc

    reason = ""
    if args.kind == "m32":
        if record("probe") != 0:
            reason = "host cc -m32 probe failed (ia32 multilib unavailable)"
    elif args.kind == "p11kit":
        if record("have_python") != 0 or record("load") != 0:
            reason = "host python3 cannot load libp11-kit.so.0"
    elif args.kind == "ext4loop":
        if record("have_mkfs") != 0:
            reason = "mkfs.ext4 not found (install e2fsprogs)"
        elif record("truncate") != 0 or record("mkfs") != 0:
            reason = "mkfs.ext4 could not make a probe image"
        elif record("mkdir") != 0 or record("mount") != 0:
            reason = "cannot loop-mount ext4 (no loop device or no ext4 in this kernel)"
    else:
        raise Refusal(f"unknown preflight kind: [{args.kind}]")
    if reason:
        write_decision(args.decision, "unavailable")
        write_reason(args.reason_file, (reason + "\n").encode("utf-8"))
        return judge.finish("unavailable", 0, reason)
    write_decision(args.decision, "ok")
    write_reason(args.reason_file, b"")
    return judge.finish("ok", 0, f"{args.kind} available")


def judge_staging(args, judge):
    """btrfs pair staging: loud failure, never a silent fallback."""
    _out, a_err, a_rc = tool_record(
        args.a_stdout, args.a_stderr, args.a_rc, f"{args.stage} first"
    )
    _out, b_err, b_rc = tool_record(
        args.b_stdout, args.b_stderr, args.b_rc, f"{args.stage} second"
    )
    if args.stage == "subvol":
        what = f"cannot create btrfs subvolumes under {args.mnt}"
    elif args.stage == "cp":
        what = f"cannot stage the btrfs pair ELFs under {args.mnt}"
    else:
        raise Refusal(f"unknown staging stage: [{args.stage}]")
    if a_rc != 0:
        message = f"{what}: {decode_log(a_err).strip()}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("failed", 1, message)
    if b_rc != 0:
        combined = decode_log(a_err + b_err).strip()
        message = f"{what}: {combined}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("failed", 1, message)
    return judge.finish("ok", 0, f"{args.stage} staged")


BRANCH_PREFIX = "P11SCOPE_CELL_BRANCH="
BRANCH_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")


def cell_branch_suffix(log_text):
    """The branch annotation for a cell log (empty when none)."""
    line = ""
    for candidate in log_text.splitlines():
        if BRANCH_PREFIX in candidate:
            line = candidate
    if line == "":
        return ""
    name = line.rsplit(BRANCH_PREFIX, 1)[1]
    if name == "" or BRANCH_TOKEN_RE.fullmatch(name) is None or name[0] in ".-":
        return " branch=INVALID"
    return f" branch={name}"


def append_typed_verdict(path, name, verdict, sidecar=""):
    line = f"{name}\t{verdict}" + (f"\t{sidecar}" if sidecar else "") + "\n"
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError as exc:
        raise Refusal(
            f"cannot append typed verdict for {name}: {path}: {exc.strerror or exc}"
        )


def judge_cell(args, judge):
    """One cell's verdict from its recorded log, status and clock."""
    try:
        with open(args.log, "rb") as handle:
            log_raw = handle.read()
    except OSError:
        message = f"refused: cannot read cell log: {args.log}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    log_text = decode_log(log_raw)
    rc = read_status_record(args.log_rc, "cell status")
    _out, _err, start_rc = tool_record(
        args.start_stdout, "/dev/null", args.start_rc, "cell start clock"
    )
    _out, _err, end_rc = tool_record(
        args.end_stdout, "/dev/null", args.end_rc, "cell end clock"
    )
    if start_rc != 0 or end_rc != 0:
        message = f"refused: cannot read cell clock: date rc={start_rc}/{end_rc}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        start = parse_decimal(
            decode_log(read_record(args.start_stdout, "cell start clock")).strip(),
            "cell start time",
        )
        end = parse_decimal(
            decode_log(read_record(args.end_stdout, "cell end clock")).strip(),
            "cell end time",
        )
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    seconds = end - start
    result_line = ""
    for line in log_text.splitlines():
        if line.startswith("test result:"):
            result_line = line
    if result_line == "":
        result_line = "(no test result line)"
    verdict = "FAIL"
    matrix_note = ""
    if args.joint_stdout is not None:
        try:
            joint_raw = read_record(args.joint_stdout, "joint verdict")
            joint_rc = read_status_record(args.joint_rc, "joint status")
        except Refusal:
            joint_rc, joint_lines = 99, []
        else:
            joint_lines = decode_log(joint_raw).splitlines()
        if joint_rc == 0 and len(joint_lines) == 4:
            if joint_lines[2] != "":
                result_line = joint_lines[2]
            if joint_lines[0] == "qualified":
                verdict = "PASS"
            else:
                matrix_note = (
                    f" (JOINT {joint_lines[0]} [{joint_lines[1]}]: {joint_lines[3]})"
                )
        else:
            matrix_note = (
                " (JOINT: the verdict validator produced no "
                f"verdict; see {args.joint_stdout})"
            )
    elif rc == 0:
        count = sum(1 for line in log_text.splitlines() if "test result:" in line)
        last = ""
        for line in log_text.splitlines():
            if line.strip() != "":
                last = line
        if (
            count == 1
            and last == result_line
            and OK_RESULT_RE.match(result_line) is not None
        ):
            verdict = "PASS"
    typed_sidecar = ""
    try:
        if os.path.getsize(args.sidecar) > 0:
            typed_sidecar = args.sidecar
    except OSError:
        typed_sidecar = ""
    if verdict == "PASS" and typed_sidecar:
        verdict = "FAIL"
    suffix = cell_branch_suffix(log_text) + matrix_note
    counters = load_counters(args.counters)
    typed_active = (
        args.typed_known
        and os.environ.get("P11SCOPE_KNOWN_FAILING_RESULTS", "")
        and os.environ.get("P11SCOPE_KNOWN_FAILING_HOST", "")
    )
    head = f"{args.name} rc={rc} seconds={seconds} :: {result_line}{suffix}"
    if typed_active:
        if verdict == "PASS":
            counters["xpass"] += 1
            line = f"XPASS {head} (UNEXPECTED PASS; typed known-failing row)"
            judge.say(line)
            append_typed_verdict(args.verdicts, args.name, "XPASS")
            outcome = "XPASS"
        else:
            counters["xfail"] += 1
            line = f"XFAIL {head} (typed known-failing row)"
            judge.say(line)
            append_typed_verdict(args.verdicts, args.name, "XFAIL", typed_sidecar)
            outcome = "XFAIL"
    elif args.xfail_sig is not None:
        if verdict == "PASS":
            counters["xpass"] += 1
            line = f"XPASS {head} (UNEXPECTED PASS; expected: {args.xfail_reason})"
            judge.say(line)
            append_typed_verdict(args.verdicts, args.name, "XPASS")
            outcome = "XPASS"
        elif args.xfail_sig != "" and args.xfail_sig in log_text:
            counters["xfail"] += 1
            excerpt = ""
            for line_text in log_text.splitlines():
                if args.xfail_sig in line_text:
                    excerpt = line_text[:300]
                    break
            line = f"XFAIL {head} (expected: {args.xfail_reason}; sig: {excerpt})"
            judge.say(line)
            append_typed_verdict(args.verdicts, args.name, "XFAIL")
            outcome = "XFAIL"
        else:
            counters["fail"] += 1
            line = (
                f"FAIL {head} (EXPECTED-FAILURE SIGNATURE MISMATCH; "
                f"want sig: {args.xfail_sig}; expected: "
                f"{args.xfail_reason})"
            )
            judge.say(line)
            append_typed_verdict(args.verdicts, args.name, "FAIL")
            outcome = "FAIL"
    else:
        if verdict == "PASS":
            counters["pass"] += 1
        else:
            counters["fail"] += 1
        line = f"{verdict} {head}"
        judge.say(line)
        if verdict == "FAIL":
            append_typed_verdict(args.verdicts, args.name, "FAIL", typed_sidecar)
        else:
            append_typed_verdict(args.verdicts, args.name, "PASS")
        outcome = verdict
    store_counters(args.counters, counters)
    return judge.finish(outcome, 0, line, {"rc": rc, "seconds": seconds})


def render_cell_skip(args, judge):
    """One runtime SKIP line, recorded and counted."""
    if args.reason == "":
        raise Refusal("empty skip reason")
    line = f"SKIP {args.name} :: {args.reason}"
    judge.say(line)
    append_typed_verdict(args.verdicts, args.name, "SKIP")
    counters = load_counters(args.counters)
    counters["skipped"] += 1
    store_counters(args.counters, counters)
    return judge.finish("SKIP", 0, line)


def ensure_fresh_outdir(args, judge):
    """The output directory must be fresh: create it or adopt it empty.

    Creates missing parents and the leaf itself (mode 0700); an
    existing path must be an empty directory, anything else refuses.
    With no reused directory, no stale artifact can be read back.
    """
    path = args.path
    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as exc:
        raise Refusal(
            f"refused: cannot create output parent: {parent}: {exc.strerror or exc}"
        )
    try:
        os.mkdir(path)
    except FileExistsError:
        pass
    except OSError as exc:
        raise Refusal(
            f"refused: cannot create output directory: {path}: {exc.strerror or exc}"
        )
    if not os.path.isdir(path):
        raise Refusal(f"refused: output path is not a directory: {path}")
    try:
        entries = os.listdir(path)
    except OSError as exc:
        raise Refusal(
            f"refused: cannot inspect output directory: {path}: {exc.strerror or exc}"
        )
    if entries:
        raise Refusal(f"refused: output directory exists and is not empty: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        raise Refusal(
            f"refused: cannot secure output directory: {path}: {exc.strerror or exc}"
        )
    return judge.finish("fresh", 0, "output directory is fresh")


def refuse_input_overlap(args, judge):
    """Inputs must resolve outside the output directory (realpath check)."""
    base = os.path.realpath(args.outdir)
    for raw in args.input:
        if not raw:
            continue
        resolved = os.path.realpath(raw)
        if resolved == base or resolved.startswith(base + os.sep):
            message = f"refused: input overlaps the output directory: {raw}"
            judge.warn(f"{judge.prog}: {message}")
            return judge.finish("overlap", 2, message)
    return judge.finish("disjoint", 0, "inputs are outside the output")


def render_summary(args, judge):
    """The campaign SUMMARY from the counters plus static skips."""
    static = parse_decimal(args.static_skipped, "static skipped count")
    counters = load_counters(args.counters)
    line = (
        f"SUMMARY pass={counters['pass']} fail={counters['fail']} "
        f"skipped={static + counters['skipped']} "
        f"xfail={counters['xfail']} xpass={counters['xpass']}"
    )
    judge.say(line)
    return judge.finish("rendered", 0, line, dict(counters))


def judge_gate_step(args, judge):
    """Short-circuit gate: proceed only when the step's rc is 0."""
    rc = read_status_record(args.step_rc, f"{args.step} status")
    if rc == 0:
        write_decision(args.decision, "proceed")
        return judge.finish("proceed", 0, f"{args.step} succeeded")
    write_decision(args.decision, "stop")
    return judge.finish("stop", 0, f"{args.step} rc={rc}")


def judge_campaign(args, judge):
    """The final gate: relay the ledger judgment, decide the exit code."""
    results_set = os.environ.get("P11SCOPE_KNOWN_FAILING_RESULTS", "") != ""
    host_set = os.environ.get("P11SCOPE_KNOWN_FAILING_HOST", "") != ""
    ledger_ok = True
    if results_set != host_set:
        judge.warn(
            f"{judge.prog}: typed known-failing results need both "
            f"P11SCOPE_KNOWN_FAILING_RESULTS and "
            f"P11SCOPE_KNOWN_FAILING_HOST"
        )
        ledger_ok = False
    elif results_set:
        conv_out, conv_err, conv_rc = tool_record(
            args.converter_stdout,
            args.converter_stderr,
            args.converter_rc,
            "results converter",
        )
        judge.relay(conv_out)
        judge.relay_err(conv_err)
        if args.checker_skipped:
            ledger_ok = False
        else:
            chk_out, chk_err, chk_rc = tool_record(
                args.checker_stdout,
                args.checker_stderr,
                args.checker_rc,
                "known-failing checker",
            )
            judge.relay(chk_out)
            judge.relay_err(chk_err)
            ledger_ok = conv_rc == 0 and chk_rc == 0
    counters = load_counters(args.counters)
    if counters["fail"] == 0 and counters["xpass"] == 0 and ledger_ok:
        return judge.finish("pass", 0, "campaign passed", dict(counters))
    return judge.finish("fail", 1, "campaign failed", dict(counters))


def render_header(args, judge):
    """The results.txt header block, with a strict run timestamp."""
    _out, _err, rc = tool_record(
        args.date_stdout, args.date_stderr, args.date_rc, "run timestamp"
    )
    if rc != 0:
        message = f"refused: cannot read run timestamp: date rc={rc}"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    stamp = decode_log(read_record(args.date_stdout, "run timestamp")).strip()
    if RUN_STAMP_RE.match(stamp) is None:
        message = f"refused: malformed run timestamp: [{stamp[:80]}]"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    lines = [
        f"# {judge.prog} run: {stamp}",
        f"# binary: {args.binary}",
        f"# include_long: {args.include_long}",
        f"# include_btrfs: {args.include_btrfs}",
        f"# include_overlay: {args.include_overlay}",
        f"# include_expected_failures: {args.include_xfail}",
        f"# wide_detailed_2112: {args.wide}",
        f"# exact_selectors: {args.exact}",
        f"# selectors: {args.selectors}",
    ]
    for var in (
        "P11SCOPE_PRIV_LIFECYCLE_LOSS",
        "P11SCOPE_TEST_TIME_SCALE",
        "P11SCOPE_GETTER_STATIC_APP",
    ):
        value = os.environ.get(var, "")
        if value != "":
            lines.append(f"# opt-in: {var}={value}")
    try:
        with open(args.out, "w", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
    except OSError as exc:
        raise Refusal(f"cannot write results header: {args.out}: {exc.strerror or exc}")
    for line in lines:
        if line.startswith("# opt-in: "):
            judge.warn(line)
    return judge.finish("rendered", 0, "results header written", {"lines": len(lines)})


def judge_uid(args, judge):
    """The root gate: usage refusal unless uid 0."""
    _out, _err, rc = tool_record(
        args.id_stdout, args.id_stderr, args.id_rc, "uid probe"
    )
    if rc != 0:
        message = "refused: cannot read uid"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    try:
        uid = parse_decimal(
            decode_log(read_record(args.id_stdout, "uid probe")).strip(), "uid"
        )
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    if uid != 0:
        message = "must be run as root (this campaign loads BPF)"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 64, message)
    return judge.finish("ok", 0, "running as root")


def judge_nofile(args, judge):
    """The file-descriptor gate: raise, then verify 65536."""
    _out, _err, set_rc = tool_record(
        args.set_stdout, args.set_stderr, args.set_rc, "nofile raise"
    )
    if set_rc != 0:
        message = "cannot raise RLIMIT_NOFILE to 65536"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 1, message)
    _out, _err, get_rc = tool_record(
        args.get_stdout, args.get_stderr, args.get_rc, "nofile read"
    )
    if get_rc != 0:
        message = "refused: cannot read RLIMIT_NOFILE"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    text = decode_log(read_record(args.get_stdout, "nofile read")).strip()
    if text == "unlimited":
        return judge.finish("ok", 0, "RLIMIT_NOFILE is unlimited")
    try:
        nofile = parse_decimal(text, "RLIMIT_NOFILE")
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        return judge.finish("refused", 2, str(exc))
    if nofile < 65536:
        message = f"RLIMIT_NOFILE stuck at {nofile}, need 65536"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 1, message)
    return judge.finish("ok", 0, f"RLIMIT_NOFILE is {nofile}")


def judge_timescale(args, judge):
    """The opt-in time-scale knob: empty, or a number from 1 to 4."""
    value = args.value
    if value == "":
        return judge.finish("ok", 0, "no time scale")
    if re.fullmatch(r"[0-9]+(\.[0-9]+)?", value) is None or not 1 <= float(value) <= 4:
        message = f"P11SCOPE_TEST_TIME_SCALE={value}: must be a number from 1 to 4"
        judge.warn(f"{judge.prog}: {message}")
        return judge.finish("refused", 2, message)
    return judge.finish("ok", 0, f"time scale {value}")


def judge_cell_suffix(args, judge):
    """Branch suffix for one log (the sourcing shim's judge)."""
    try:
        with open(args.log, "rb") as handle:
            text = decode_log(handle.read())
    except OSError:
        text = ""
    sys.stdout.write(cell_branch_suffix(text))
    sys.stdout.flush()
    return judge.finish("rendered", 0, "branch suffix rendered")


def judge_match_xfail(args, judge):
    """Signature gate: 0 on a nonempty match, 1 otherwise."""
    if args.sig == "":
        return judge.finish("no-match", 1, "empty signature never matches")
    try:
        with open(args.log, "rb") as handle:
            text = decode_log(handle.read())
    except OSError:
        return judge.finish("no-match", 1, "unreadable log never matches")
    if args.sig in text:
        return judge.finish("match", 0, "signature matched")
    return judge.finish("no-match", 1, "signature not found")


def add_common(parser):
    parser.add_argument("--prog", default=PROG_DEFAULT)
    parser.add_argument("--record", default=None)


def add_record(parser, prefix, what="tool"):
    parser.add_argument(
        f"--{prefix}-stdout", required=True, help=f"recorded {what} stdout"
    )
    parser.add_argument(
        f"--{prefix}-stderr", required=True, help=f"recorded {what} stderr"
    )
    parser.add_argument(f"--{prefix}-rc", required=True, help=f"recorded {what} status")


def add_decision(parser):
    parser.add_argument("--decision", required=True)
    parser.add_argument("--reason-file", required=True)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Judge recorded tool outputs for the privileged runner."
    )
    sub = parser.add_subparsers(dest="judgment", required=True)

    probe = sub.add_parser("probe-membership")
    add_common(probe)
    add_record(probe, "terse", "terse listing")
    probe.add_argument("--tool", required=True)
    probe.add_argument("--member", required=True)
    add_record(probe, "hash", "tool hash")
    probe.set_defaults(func=judge_probe_membership)

    curation = sub.add_parser("verify-curation")
    add_common(curation)
    add_record(curation, "terse", "terse listing")
    curation.add_argument("--tool", required=True)
    add_record(curation, "hash", "tool hash")
    curation.add_argument("--flavor", choices=("default", "full512"), required=True)
    curation.add_argument("--array", action="append", default=[], metavar="NAME=PATH")
    curation.add_argument("--proof-names", required=True)
    curation.add_argument("--wide-only", required=True)
    curation.add_argument("--x86-only", required=False, default=None)
    curation.add_argument("--host-arch", required=False, default="x86_64")
    curation.add_argument(
        "--verify-label", choices=("none", "default", "full512"), default="none"
    )
    curation.set_defaults(func=judge_verify_curation)

    wide = sub.add_parser("verify-wide-curation")
    add_common(wide)
    add_record(wide, "terse", "terse listing")
    wide.add_argument("--tool", required=True)
    add_record(wide, "hash", "tool hash")
    wide.add_argument("--members", required=True)
    wide.add_argument("--total", type=int, default=0)
    wide.add_argument("--verify-label", choices=("none", "wide"), default="none")
    wide.set_defaults(func=judge_verify_wide_curation)

    resolve = sub.add_parser("resolve-integration-binary")
    add_common(resolve)
    resolve.add_argument("--stem", required=True)
    resolve.add_argument("--entry", required=True)
    resolve.add_argument("--depsdir", required=True)
    add_record(resolve, "raw", "candidate discovery")
    add_record(resolve, "sorted", "candidate sort")
    resolve.add_argument("--sorted-path", required=True)
    add_decision(resolve)
    resolve.set_defaults(func=judge_resolve_integration_binary)

    count = sub.add_parser("count-integration-selects")
    add_common(count)
    add_record(count, "terse", "terse listing")
    count.add_argument("--tool", required=True)
    add_record(count, "hash", "tool hash")
    count.add_argument("--entry", required=True)
    count.add_argument("--path", required=True)
    add_decision(count)
    count.set_defaults(func=judge_count_integration_selects)

    integ = sub.add_parser("judge-integration")
    add_common(integ)
    integ.add_argument("--failures", required=True)
    integ.add_argument("--total", type=int, required=True)
    integ.add_argument("--depsdir", required=True)
    integ.set_defaults(func=judge_integration)

    helper = sub.add_parser("judge-helper")
    add_common(helper)
    helper.add_argument("--helper", choices=("counter", "wrap", "btrfs"), required=True)
    helper.add_argument("--log-stdout", required=True)
    helper.add_argument("--log-stderr", required=True)
    helper.add_argument("--log-rc", required=True)
    helper.add_argument("--outdir", required=True)
    helper.add_argument("--expected-path", default="")
    add_decision(helper)
    helper.set_defaults(func=judge_helper)

    preflight = sub.add_parser("judge-preflight")
    add_common(preflight)
    preflight.add_argument(
        "--kind", choices=("m32", "p11kit", "ext4loop"), required=True
    )
    for name in (
        "probe",
        "have_python",
        "load",
        "have_mkfs",
        "truncate",
        "mkfs",
        "mkdir",
        "mount",
    ):
        preflight.add_argument(f"--{name}-rc", default=None)
    add_decision(preflight)
    preflight.set_defaults(func=judge_preflight)

    staging = sub.add_parser("judge-staging")
    add_common(staging)
    staging.add_argument("--mnt", required=True)
    staging.add_argument("--stage", choices=("subvol", "cp"), required=True)
    add_record(staging, "a", "first staging command")
    add_record(staging, "b", "second staging command")
    staging.set_defaults(func=judge_staging)

    cell = sub.add_parser("judge-cell")
    add_common(cell)
    cell.add_argument("--name", required=True)
    cell.add_argument("--log", required=True)
    cell.add_argument("--log-rc", required=True)
    cell.add_argument("--start-stdout", required=True)
    cell.add_argument("--start-rc", required=True)
    cell.add_argument("--end-stdout", required=True)
    cell.add_argument("--end-rc", required=True)
    cell.add_argument("--joint-stdout", default=None)
    cell.add_argument("--joint-rc", default=None)
    cell.add_argument("--xfail-sig", default=None)
    cell.add_argument("--xfail-reason", default="")
    cell.add_argument("--typed-known", action="store_true")
    cell.add_argument("--sidecar", required=True)
    cell.add_argument("--counters", required=True)
    cell.add_argument("--verdicts", required=True)
    cell.add_argument("--tee", required=True)
    cell.set_defaults(func=judge_cell)

    skip = sub.add_parser("render-cell-skip")
    add_common(skip)
    skip.add_argument("--name", required=True)
    skip.add_argument("--reason", required=True)
    skip.add_argument("--counters", required=True)
    skip.add_argument("--verdicts", required=True)
    skip.add_argument("--tee", required=True)
    skip.set_defaults(func=render_cell_skip)

    fresh = sub.add_parser("ensure-fresh-outdir")
    add_common(fresh)
    fresh.add_argument("--path", required=True)
    fresh.set_defaults(func=ensure_fresh_outdir)

    overlap = sub.add_parser("refuse-input-overlap")
    add_common(overlap)
    overlap.add_argument("--outdir", required=True)
    overlap.add_argument("--input", action="append", default=[])
    overlap.set_defaults(func=refuse_input_overlap)

    summary = sub.add_parser("render-summary")
    add_common(summary)
    summary.add_argument("--counters", required=True)
    summary.add_argument("--static-skipped", required=True)
    summary.add_argument("--tee", required=True)
    summary.set_defaults(func=render_summary)

    gate = sub.add_parser("gate-step")
    add_common(gate)
    gate.add_argument("--step", required=True)
    gate.add_argument("--step-rc", required=True)
    gate.add_argument("--decision", required=True)
    gate.set_defaults(func=judge_gate_step)

    campaign = sub.add_parser("judge-campaign")
    add_common(campaign)
    campaign.add_argument("--counters", required=True)
    campaign.add_argument("--converter-stdout", required=True)
    campaign.add_argument("--converter-stderr", required=True)
    campaign.add_argument("--converter-rc", required=True)
    campaign.add_argument("--checker-stdout", default="/dev/null")
    campaign.add_argument("--checker-stderr", default="/dev/null")
    campaign.add_argument("--checker-rc", default="/dev/null")
    campaign.add_argument("--checker-skipped", action="store_true")
    campaign.set_defaults(func=judge_campaign)

    header = sub.add_parser("render-header")
    add_common(header)
    add_record(header, "date", "run timestamp")
    header.add_argument("--binary", required=True)
    header.add_argument("--include-long", required=True)
    header.add_argument("--include-btrfs", required=True)
    header.add_argument("--include-overlay", required=True)
    header.add_argument("--include-xfail", required=True)
    header.add_argument("--wide", required=True)
    header.add_argument("--exact", required=True)
    header.add_argument("--selectors", required=True)
    header.add_argument("--out", required=True)
    header.set_defaults(func=render_header)

    uid = sub.add_parser("judge-uid")
    add_common(uid)
    add_record(uid, "id", "uid probe")
    uid.set_defaults(func=judge_uid)

    nofile = sub.add_parser("judge-nofile")
    add_common(nofile)
    add_record(nofile, "set", "nofile raise")
    add_record(nofile, "get", "nofile read")
    nofile.set_defaults(func=judge_nofile)

    timescale = sub.add_parser("judge-timescale")
    add_common(timescale)
    timescale.add_argument("--value", required=True)
    timescale.set_defaults(func=judge_timescale)

    suffix = sub.add_parser("cell-suffix")
    add_common(suffix)
    suffix.add_argument("--log", required=True)
    suffix.set_defaults(func=judge_cell_suffix)

    match = sub.add_parser("match-xfail")
    add_common(match)
    match.add_argument("--log", required=True)
    match.add_argument("--sig", required=True)
    match.set_defaults(func=judge_match_xfail)

    return parser


def main(argv):
    args = build_parser().parse_args(argv)
    judge = Judge(
        args.judgment,
        args.prog,
        record_path=args.record,
        tee_path=getattr(args, "tee", None),
    )
    try:
        return args.func(args, judge)
    except Refusal as exc:
        judge.warn(f"{judge.prog}: {exc}")
        try:
            return judge.finish("refused", 2, str(exc))
        except Refusal as nested:
            sys.stderr.write(f"{judge.prog}: {nested}\n")
            return 2
    except Exception as exc:  # noqa: BLE001 - typed refusal, never a trace
        sys.stderr.write(
            f"{judge.prog}: refused: internal verdict error in {args.judgment}: {exc}\n"
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
