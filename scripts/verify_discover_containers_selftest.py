#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Discover-lane self-test oracle, extracted from scripts/verify-discover-containers.sh.

Runs the driver's unprivileged self-test over synthetic manifests: the
container pin checks (every claimed pin refuses its mutations), the
version-matrix oracle mutations, and the SoftHSM record-count check. It
needs no docker, no network and no container image.

The driver calls this file as
    python3 -I scripts/verify_discover_containers_selftest.py WORK ORACLE RECORDS DRIVER MATRIX
with a work directory, the jq oracle path, the SoftHSM record count, the
driver path and the matrix Dockerfile. It is not a tests/python suite:
the driver's own self-test entry is what the hosted pipeline runs.
"""
import copy
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

work, oracle, records = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
script_path, matrix_path = Path(sys.argv[4]), Path(sys.argv[5])

# Where this file splits the driver: the declarations above DRIVER_CALL
# carry the image pins, and PRODUCTION_MARKER opens the pinned production
# lane. All three are load-bearing and pinned exactly once: the full
# self-test invocation, then the marker immediately after it, then
# production. A renamed file, a re-spelled invocation, a moved or
# duplicated marker, or any line inserted between the invocation and the
# marker fails loudly instead of checking the wrong region: nothing
# executable lies outside the scanned regions.
DRIVER_CALL = "    python3 -I scripts/verify_discover_containers_selftest.py"
DRIVER_CALL_FULL = (
    DRIVER_CALL
    + ' "$st_work" "$ORACLE" "$SOFTHSM_FUNCTION_RECORDS" "$0" \\\n'
    + "        scripts/matrix/Dockerfile\n"
)
PRODUCTION_MARKER = "\n# SELFTEST_PRODUCTION_BEGIN\n"
PRODUCTION_MARKER_LINE = "# SELFTEST_PRODUCTION_BEGIN\n"

EXPECTED_PINS = (
    "DISCOVER_GLIBC_BUILD_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8",
    "DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE=rust:1.99.1-bookworm@sha256:8bf7188ae46ad73b801c8d405eedc13ce63a7852b562885743a56890723549a8",
    "DISCOVER_GLIBC_RUN_IMAGE=ubuntu:noble-20260810@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517",
    "DISCOVER_GLIBC_RUN_PLATFORM_IMAGE=ubuntu:noble-20260810@sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316",
    "DISCOVER_MUSL_IMAGE=rust:1.99.1-alpine3.22@sha256:731f64e16c12af70970d9a3655eecb1eecab4898352f09688a8e5ca2ab8b77c5",
    "DISCOVER_MUSL_PLATFORM_IMAGE=rust:1.99.1-alpine3.22@sha256:6d199c50733bbd8f001c28042caeae57707725bc7843596a15ea476c300a0cbb",
    "UBUNTU_APT_SNAPSHOT=20260810T000000Z",
    "ALPINE_MAIN_REPOSITORY=https://dl-cdn.alpinelinux.org/alpine/v3.22/main",
)
EXPECTED_APK_PACKAGES = (
    "binutils=2.44-r3",
    "file=5.46-r2",
    "gcc=14.2.0-r6",
    "gmp=6.3.0-r3",
    "isl26=0.26-r1",
    "jansson=2.14.1-r0",
    "jq=1.8.2-r0",
    "libatomic=14.2.0-r6",
    "libcap-ng=0.8.5-r0",
    "libcrypto3=3.5.9-r0",
    "libgcc=14.2.0-r6",
    "libgomp=14.2.0-r6",
    "libmagic=5.46-r2",
    "libncursesw=6.5_p20250503-r0",
    "libstdc++=14.2.0-r6",
    "mpc1=1.3.1-r1",
    "mpfr4=4.2.1_p1-r0",
    "musl=1.2.5-r13",
    "musl-dev=1.2.5-r13",
    "ncurses-terminfo-base=6.5_p20250503-r0",
    "oniguruma=6.9.10-r0",
    "readline=8.2.13-r1",
    "setpriv=2.41.6-r1",
    "softhsm=2.6.1-r6",
    "sqlite=3.49.2-r1",
    "sqlite-libs=3.49.2-r1",
    "zlib=1.3.2-r1",
    "zstd-libs=1.5.7-r0",
)
# Expected `apk info -v | sort` closure: actual pinned-image package DB
# (30 packages) plus the 12 absent exact requests, checked against the
# official v3.22 APKINDEX dependencies. This is an inferred expectation;
# the runtime comparison below must prove the installed set. Any extra
# solver dependency fails the lane. Names use apk's `name-version` format.
EXPECTED_MUSL_APK_INFO = (
    "alpine-baselayout-3.7.0-r0",
    "alpine-baselayout-data-3.7.0-r0",
    "alpine-keys-2.5-r0",
    "alpine-release-3.22.7-r0",
    "apk-tools-2.14.12-r0",
    "binutils-2.44-r3",
    "busybox-1.37.0-r20",
    "busybox-binsh-1.37.0-r20",
    "ca-certificates-20261020-r0",
    "ca-certificates-bundle-20261020-r0",
    "file-5.46-r2",
    "gcc-14.2.0-r6",
    "gmp-6.3.0-r3",
    "isl26-0.26-r1",
    "jansson-2.14.1-r0",
    "jq-1.8.2-r0",
    "libapk2-2.14.12-r0",
    "libatomic-14.2.0-r6",
    "libcap-ng-0.8.5-r0",
    "libcrypto3-3.5.9-r0",
    "libgcc-14.2.0-r6",
    "libgomp-14.2.0-r6",
    "libmagic-5.46-r2",
    "libncursesw-6.5_p20250503-r0",
    "libssl3-3.5.9-r0",
    "libstdc++-14.2.0-r6",
    "mpc1-1.3.1-r1",
    "mpfr4-4.2.1_p1-r0",
    "musl-1.2.5-r13",
    "musl-dev-1.2.5-r13",
    "musl-utils-1.2.5-r13",
    "ncurses-terminfo-base-6.5_p20250503-r0",
    "oniguruma-6.9.10-r0",
    "readline-8.2.13-r1",
    "scanelf-1.3.8-r1",
    "setpriv-2.41.6-r1",
    "softhsm-2.6.1-r6",
    "sqlite-3.49.2-r1",
    "sqlite-libs-3.49.2-r1",
    "ssl_client-1.37.0-r20",
    "zlib-1.3.2-r1",
    "zstd-libs-1.5.7-r0",
)
# The glibc runtime check container installs from the live noble archive
# (snapshot.ubuntu.com outage on 2026-12-04; exact versions are not needed
# for a runtime check): exactly these two live apt lines are allowed.
PRODUCTION_LIVE_APT = (
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null",
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux >/dev/null",
)
# The matrix test image installs from the live noble archive too (same
# outage): exactly these two hardened live apt lines are allowed.
MATRIX_LIVE_APT = (
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update ",
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends softhsm2 ",
)
MATRIX_FROM = (
    "FROM ubuntu:noble-20260810@sha256:"
    "1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316"
)
# Exact production function-definition multiset. run_discover is
# defined once per container script; every other helper once.
EXPECTED_FUNCTION_DEFINITIONS = {
    "discover_usage": 1,
    "facts_identity_valid": 1,
    "bind_prepared_ledger": 1,
    "network_readback": 1,
    "cleanup_network": 1,
    "cleanup": 1,
    "create_owned": 1,
    "create_discover_network": 1,
    "run_discover": 2,
}
# Exact fetch invocations through the shared helper, in
# whitespace-compacted form: stage name plus retry policy plus the
# fetch command. The apk entry pins the call header through `add -q`;
# the 28 packages after it belong to EXPECTED_APK_PACKAGES and the
# tuple check below. Retry semantics live in scripts/fetch-retry.sh
# (behaviorally tested there); placement (no fetch outside these
# calls, in any spelling) belongs to the structural lint.
EXPECTED_RETRY_CALLS = (
    'retry_fetch discover:glibc-run-pull 3 30 300 -- '
    'docker pull -q "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE"',
    'retry_fetch discover:glibc-build-pull 3 30 300 -- '
    'docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"',
    'retry_fetch discover:musl-pull 3 30 300 -- '
    'docker pull -q "$DISCOVER_MUSL_PLATFORM_IMAGE"',
    'retry_fetch discover:musl-apk 3 30 0 -- '
    'apk --no-cache --repositories-file /dev/null '
    '--repository "$ALPINE_MAIN_REPOSITORY" add -q',
    'retry_fetch discover:glibc-apt-update 1 0 600 -- '
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 '
    '-o Acquire::https::Timeout=300 update -q >/dev/null',
    'retry_fetch discover:glibc-apt-install 1 0 600 -- '
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 '
    '-o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux '
    '>/dev/null',
)


def check_container_pins(script, matrix):
    if script.count(DRIVER_CALL_FULL) != 1:
        raise ValueError(
            "driver self-test invocation is missing, duplicated, or re-spelled"
        )
    if script.count(PRODUCTION_MARKER_LINE) != 1:
        raise ValueError("production marker is missing or duplicated")
    declarations, _, after_call = script.partition(DRIVER_CALL_FULL)
    if not after_call.startswith(PRODUCTION_MARKER_LINE):
        raise ValueError(
            "production marker must immediately follow the self-test invocation"
        )
    production = after_call[len(PRODUCTION_MARKER_LINE):].replace("\\\n", " ")
    contract_source = declarations + production
    normalized_matrix = matrix.replace("\\\n", " ")

    # No dead string literals: a line holding only a quote character
    # opens or closes a multi-line string whose content is data, never
    # executed shell. Every legitimate quote in this script opens and
    # closes mid-line, so a lone quote line can only smuggle code-shaped
    # text past the substring pins below (which cannot tell string data
    # from live shell); placement itself belongs to the structural lint.
    for lineno, line in enumerate(production.splitlines(), 1):
        if line.strip() in ("'", '"'):
            raise ValueError(
                f"lone quote line {lineno} smuggles string data as code")

    # No unlisted function definitions: a retry loop buried in an
    # uncalled function keeps every substring pin above green while
    # never executing, so the definition set itself is pinned by
    # exact multiset (run_discover is defined once per container).
    # A new helper belongs in this list in the same patch.
    found_definitions = {}
    for line in production.splitlines():
        match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{",
                         line)
        if match:
            found_definitions[match.group(1)] = \
                found_definitions.get(match.group(1), 0) + 1
    if found_definitions != EXPECTED_FUNCTION_DEFINITIONS:
        raise ValueError(
            "function definition set differs from the pinned multiset")

    for pin in EXPECTED_PINS:
        if contract_source.count(pin) != 1:
            raise ValueError(f"missing or duplicated pin: {pin}")
    production_tokens = production.split()
    for package in EXPECTED_APK_PACKAGES:
        if production_tokens.count(package) != 1:
            raise ValueError(f"missing or duplicated Alpine package pin: {package}")
    matrix_froms = [
        line.strip() for line in matrix.splitlines()
        if line.lstrip().startswith("FROM ")
    ]
    if matrix_froms != [MATRIX_FROM]:
        raise ValueError("matrix base is not the approved linux/amd64 manifest")
    # Both check containers (driver glibc runtime, matrix test image) install
    # from the live noble archive: exactly their pinned hardened live apt
    # lines are allowed. Each allowed line is stripped once, then any
    # surviving apt-get update/install without -S ahead of the subcommand is
    # an unpinned live operation -- options (-o ...) between apt-get and the
    # subcommand do not satisfy the selector.
    for label, text, allowed in (
        ("driver", production, PRODUCTION_LIVE_APT),
        ("matrix", normalized_matrix, MATRIX_LIVE_APT),
    ):
        remainder = text
        for line in allowed:
            if remainder.count(line) != 1:
                raise ValueError(
                    f"{label} allowed live apt line is missing or duplicated: {line}"
                )
            remainder = remainder.replace(line, "", 1)
        for apt_match in re.finditer(
            r"\bapt-get\s+([^&;\n|]*?)\b(update|install)\b", remainder
        ):
            if not re.search(r"(?:^|\s)-S(?:\s|$)", apt_match.group(1)):
                raise ValueError(
                    f"{label} live apt operation lacks an intervening snapshot selector"
                )
    if not re.search(
        r'--repositories-file\s+/dev/null\s+'
        r'--repository\s+"\$ALPINE_MAIN_REPOSITORY"\s+add\b',
        production,
    ):
        raise ValueError("Alpine package origin is not exclusive")
    # The install rides inside one retry_fetch call (collapsed to a
    # single logical line above); the tuple below parses the words
    # after its `add`. Any second install line, here or elsewhere,
    # fails the structural lint, which owns placement.
    apk_install_calls = [
        line.strip() for line in production.splitlines()
        if re.match(r"retry_fetch\s+\S+\s+\d+\s+\d+\s+\d+\s+--\s+apk\s",
                    line.strip())
    ]
    if len(apk_install_calls) != 1:
        raise ValueError("expected exactly one Alpine package install")
    apk_info_lines = [
        line.strip() for line in production.splitlines()
        if line.lstrip().startswith("apk ") and "info -v" in line
    ]
    if len(apk_info_lines) != 1:
        raise ValueError("expected exactly one Alpine installed-set recording")
    apk_words = shlex.split(apk_install_calls[0])
    try:
        add_index = apk_words.index("add")
    except ValueError as error:
        raise ValueError("Alpine package install lacks add operation") from error
    apk_packages = tuple(
        word for word in apk_words[add_index + 1:]
        if not word.startswith("-")
    )
    for package in apk_packages:
        if "=" not in package:
            raise ValueError(f"Alpine package is not exact-versioned: {package}")
    if apk_packages != EXPECTED_APK_PACKAGES:
        raise ValueError("Alpine package set differs from the approved closure")
    if production.count("apk info -v 2>/dev/null | sort > /receipt/musl-apk-info.txt") != 1:
        raise ValueError("Alpine installed set is not recorded to the receipt mount")
    production_lines = [line.strip() for line in production.splitlines()]
    for installed in EXPECTED_MUSL_APK_INFO:
        if production_lines.count(installed) != 1:
            raise ValueError(f"missing or duplicated recorded Alpine install: {installed}")
    required_apk_checks = (
        'cmp -s "$DISCOVER_WORK/musl-apk-expected.txt" "$DISCOVER_WORK/musl-apk-info.txt"',
        '"$DISCOVER_WORK/musl-apk-info.txt" "$LANE14_ARTIFACTS/discover.musl-apk-info.txt"',
        "musl_apk_info_sha256",
    )
    for check in required_apk_checks:
        if check not in production:
            raise ValueError(f"missing Alpine installed-set receipt check: {check}")
    if re.search(r"\bdocker\s+manifest\b", production):
        raise ValueError("driver path performs a runtime docker manifest operation")
    compact_production = re.sub(r"\s+", " ", production)
    required_driver_uses = (
        '"$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE" sh -ec',
        '"$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE" sh -ec',
        '"$DISCOVER_MUSL_PLATFORM_IMAGE" sh -ec',
    )
    for use in required_driver_uses:
        if compact_production.count(use) != 1:
            raise ValueError(f"missing or duplicated recorded platform use: {use}")
    for call in EXPECTED_RETRY_CALLS:
        if compact_production.count(call) != 1:
            raise ValueError(f"missing or duplicated fetch call: {call}")


script_source = script_path.read_text()
matrix_source = matrix_path.read_text()
check_container_pins(script_source, matrix_source)


def mutate_production(source, old, new):
    before, production = source.split(PRODUCTION_MARKER, 1)
    if old not in production:
        raise SystemExit(f"self-test mutation target absent: {old}")
    return before + PRODUCTION_MARKER + production.replace(old, new, 1)


def mutate_before_marker(source, payload):
    anchor = "        scripts/matrix/Dockerfile\n# SELFTEST_PRODUCTION_BEGIN"
    if source.count(anchor) != 1:
        raise SystemExit(f"self-test pre-marker anchor drifted: {anchor!r}")
    return source.replace(
        anchor,
        "        scripts/matrix/Dockerfile\n" + payload + "# SELFTEST_PRODUCTION_BEGIN",
        1,
    )


def mutate_after_marker(source, payload):
    if source.count(PRODUCTION_MARKER_LINE) != 1:
        raise SystemExit("self-test marker-line anchor drifted")
    return source.replace(
        PRODUCTION_MARKER_LINE, PRODUCTION_MARKER_LINE + payload, 1
    )


# The marker-gap reproducer shape: the sourced helper line moved
# earlier plus a valid retry_fetch apt call. Execution order is
# immaterial to this textual oracle; the smuggled call's position is
# what each mutant below varies.
FETCH_SOURCE_LINE = ". scripts/fetch-retry.sh\n"
SMUGGLED_APT_CALL = (
    "retry_fetch discover:smuggled-apt 1 0 60 -- "
    "apt-get -o Acquire::Retries=5 install -qy curl >/dev/null\n"
)


def smuggled_script(source, placer):
    if source.count(FETCH_SOURCE_LINE) != 1:
        raise SystemExit("fetch-retry source anchor drifted")
    moved = source.replace(FETCH_SOURCE_LINE, "", 1)
    return placer(moved, FETCH_SOURCE_LINE + SMUGGLED_APT_CALL)


pin_mutations = (
    (
        "mutable matrix base",
        script_source,
        matrix_source.replace(MATRIX_FROM, "FROM ubuntu:24.04"),
    ),
    (
        "unpinned live apt package",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux curl',
        ),
        matrix_source,
    ),
    (
        "unhardened matrix apt update",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update',
            "apt-get update",
            1,
        ),
    ),
    (
        "live apt without retries",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux >/dev/null',
            'apt-get install -qy gcc jq softhsm2 util-linux >/dev/null',
        ),
        matrix_source,
    ),
    (
        "matrix apt install without retries",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends softhsm2',
            'apt-get install -y --no-install-recommends softhsm2',
            1,
        ),
    ),
    (
        "added live apt with options",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux >/dev/null',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux >/dev/null\n  apt-get -o Acquire::Retries=5 install -qy curl >/dev/null',
        ),
        matrix_source,
    ),
    (
        "added live matrix apt with options",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends softhsm2 \\\n',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends softhsm2 \\\n    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends curl \\\n',
            1,
        ),
    ),
    (
        "unpinned Alpine package",
        mutate_production(script_source, "musl-dev=1.2.5-r13", "musl-dev"),
        matrix_source,
    ),
    (
        "new unpinned Alpine package",
        mutate_production(
            script_source,
            "zstd-libs=1.5.7-r0",
            "zstd-libs=1.5.7-r0 curl",
        ),
        matrix_source,
    ),
    (
        "non-exclusive Alpine package origin",
        mutate_production(script_source, "--repositories-file /dev/null ", ""),
        matrix_source,
    ),
    (
        "unrecorded Alpine installed set",
        mutate_production(
            script_source,
            "apk info -v 2>/dev/null | sort > /receipt/musl-apk-info.txt",
            "apk info -v 2>/dev/null | sort",
        ),
        matrix_source,
    ),
    (
        "unchecked Alpine installed set",
        mutate_production(
            script_source,
            'cmp -s "$DISCOVER_WORK/musl-apk-expected.txt" "$DISCOVER_WORK/musl-apk-info.txt"',
            'cmp -s "$DISCOVER_WORK/musl-apk-info.txt" "$DISCOVER_WORK/musl-apk-info.txt"',
        ),
        matrix_source,
    ),
    (
        "incomplete Alpine installed-set closure",
        mutate_production(script_source, "softhsm-2.6.1-r6", "softhsm-removed"),
        matrix_source,
    ),
    (
        "added mutable matrix stage",
        script_source,
        matrix_source + "\nFROM ubuntu:24.04\n",
    ),
    (
        "second live archive update",
        mutate_production(
            script_source,
            "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null\n",
            "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null\n  apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null\n",
        ),
        matrix_source,
    ),
    (
        "matrix apt update removed",
        script_source,
        matrix_source.replace(
            "RUN apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update \\\n    && ",
            "RUN ",
            1,
        ),
    ),
    (
        "wrong linux platform manifest",
        script_source.replace(
            "6d199c50733bbd8f001c28042caeae57707725bc7843596a15ea476c300a0cbb",
            "4cd7a3f9ccccbdf1825d14a015a30ac19bf8b959ec3d18aa5da8e6a17ce7ec70",
            1,
        ),
        matrix_source,
    ),
    (
        "retry call demoted to inert string (single quote)",
        mutate_production(
            mutate_production(
                script_source,
                'retry_fetch discover:glibc-run-pull 3 30 300 -- \\\n',
                'dead_all_pull=\n\'\nretry_fetch discover:glibc-run-pull 3 30 300 -- \\\n',
            ),
            '    docker pull -q "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE"\n',
            '    docker pull -q "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE"\n\'\n',
        ),
        matrix_source,
    ),
    (
        "retry call demoted to inert string (double quote)",
        mutate_production(
            mutate_production(
                script_source,
                'retry_fetch discover:glibc-build-pull 3 30 300 -- \\\n',
                'dead_all_pull=\n"\nretry_fetch discover:glibc-build-pull 3 30 300 -- \\\n',
            ),
            '    docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"\n',
            '    docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"\n"\n',
        ),
        matrix_source,
    ),
    (
        "apk call demoted to inert string",
        mutate_production(
            mutate_production(
                script_source,
                '  retry_fetch discover:musl-apk 3 30 0 -- \\\n',
                '  dead_all_apk=\n  \'\n  retry_fetch discover:musl-apk 3 30 0 -- \\\n',
            ),
            '      zstd-libs=1.5.7-r0\n  apk info -v',
            '      zstd-libs=1.5.7-r0\n  \'\n  apk info -v',
        ),
        matrix_source,
    ),
    (
        "retry call buried in a never-called function",
        mutate_production(
            script_source,
            'retry_fetch discover:glibc-build-pull 3 30 300 -- \\\n'
            '    docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"\n',
            'dead_retry_template() {\n'
            'retry_fetch discover:glibc-build-pull 3 30 300 -- \\\n'
            '    docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"\n'
            '}\n',
        ),
        matrix_source,
    ),
    (
        "apk call buried in a never-called function",
        mutate_production(
            mutate_production(
                script_source,
                '  retry_fetch discover:musl-apk 3 30 0 -- \\\n',
                '  dead_apk_retry_template() {\n  retry_fetch discover:musl-apk 3 30 0 -- \\\n',
            ),
            '      zstd-libs=1.5.7-r0\n  apk info -v',
            '      zstd-libs=1.5.7-r0\n  }\n  apk info -v',
        ),
        matrix_source,
    ),
    (
        "live apt smuggled before the marker",
        smuggled_script(script_source, mutate_before_marker),
        matrix_source,
    ),
    (
        "live apt smuggled after the marker",
        smuggled_script(script_source, mutate_after_marker),
        matrix_source,
    ),
    (
        "re-spelled self-test invocation",
        script_source.replace(
            DRIVER_CALL,
            "    python3 -I ./scripts/verify_discover_containers_selftest.py",
            1,
        ),
        matrix_source,
    ),
    (
        "duplicated production marker",
        mutate_after_marker(script_source, "# SELFTEST_PRODUCTION_BEGIN\n"),
        matrix_source,
    ),
    (
        "removed production marker",
        script_source.replace(
            PRODUCTION_MARKER, "\n# SELFTEST_PRODUCTION_REMOVED\n", 1
        ),
        matrix_source,
    ),
)
# Placement mutants (a bare fetch outside retry_fetch, in any
# spelling) live in the structural lint's battery
# (tests/python/test_fetch_placement_lint.py), which owns placement
# by construction; the pins above own content, not placement.
for label, mutated_script, mutated_matrix in pin_mutations:
    try:
        check_container_pins(mutated_script, mutated_matrix)
    except ValueError as error:
        print(f"container pin mutation rejected: {label}: {error}")
    else:
        raise SystemExit(f"container pin mutation accepted: {label}")
print(f"container pin mutations rejected: OK ({len(pin_mutations)} lanes)")


def surface(major, minor, count, name=None, error=None):
    return {
        "version": {"major": major, "minor": minor},
        "walk": {"status": "full"},
        "functions": [{"name": f"C_{index}"} for index in range(count)],
        "source": {
            "classification": "corroborated_standard_prefix" if name or error else "exact",
            "name_lossy": name,
            "name_error": error,
        },
    }


GOOD = {
    "surfaces": [
        surface(2, 40, 68),
        surface(3, 0, 92),
        surface(3, 1, 92),
        surface(3, 2, 104),
        surface(3, 2, 104, name="Acme Standard ABI"),
        surface(3, 0, 92, error="null name pointer"),
    ],
    "vendor_interfaces": [{"name_lossy": "Vendor Pretend"}],
}


def accepted(document):
    path = work / "candidate.json"
    path.write_text(json.dumps(document))
    return subprocess.run(
        ["jq", "-e", "-f", oracle, str(path)], capture_output=True
    ).returncode == 0


def mutate(index, **changes):
    document = copy.deepcopy(GOOD)
    document["surfaces"][index].update(changes)
    return document


def mutate_version(major, minor, **changes):
    """Every surface publishing this version, so no sibling surface can still
    satisfy the claim under test."""
    document = copy.deepcopy(GOOD)
    for entry in document["surfaces"]:
        if entry["version"] == {"major": major, "minor": minor}:
            entry.update(changes)
    return document


if not accepted(GOOD):
    raise SystemExit("the unmutated version-matrix oracle document was rejected")

mutations = [
    ("2.40 slot count", mutate_version(2, 40, functions=[{}] * 67)),
    ("3.0 slot count", mutate_version(3, 0, functions=[{}] * 68)),
    ("3.1 slot count", mutate_version(3, 1, functions=[{}] * 104)),
    ("3.2 slot count", mutate_version(3, 2, functions=[{}] * 92)),
    ("full walk status", mutate_version(2, 40, walk={"status": "partial"})),
    ("published version", mutate_version(2, 40, version={"major": 2, "minor": 41})),
    (
        "alternate name classification",
        mutate(4, source={"classification": "vendor", "name_lossy": "Acme Standard ABI"}),
    ),
    (
        "alternate name spelling",
        mutate(4, source={"classification": "corroborated_standard_prefix", "name_lossy": "Other"}),
    ),
    (
        "null name error",
        mutate(5, source={"classification": "corroborated_standard_prefix", "name_error": None}),
    ),
    ("vendor interface", {**copy.deepcopy(GOOD), "vendor_interfaces": []}),
]
for label, document in mutations:
    if accepted(document):
        raise SystemExit(f"mutation accepted: {label}")

# The SoftHSM record-count claim both container lanes make, with the exact
# pattern they count with: an exact-count manifest passes and a short one does
# not, so `test "$n" = 68` cannot pass on a truncated manifest.
def counted(total):
    path = work / f"softhsm-{total}.json"
    path.write_text(
        json.dumps({"functions": [{"name": f"C_{index}"} for index in range(total)]}, indent=2)
    )
    return int(
        subprocess.run(
            ["sh", "-c", f'grep -c \'"name": "C_\' {path}'], capture_output=True, text=True
        ).stdout.strip()
    )


if counted(records) != records:
    raise SystemExit(f"record-count oracle counted {counted(records)}, want {records}")
if counted(records - 1) == records:
    raise SystemExit("record-count oracle cannot distinguish a short manifest")
print(f"discover-containers oracle mutations rejected: OK ({len(mutations)} lanes)")
