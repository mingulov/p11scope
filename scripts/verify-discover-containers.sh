#!/bin/sh -eu
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Gate G1: p11scope-discover runs against SoftHSM2 and the deterministic
# 68/92/104 table fixture in ubuntu (glibc) and alpine (musl). Both helper
# builds are DYNAMIC (a static helper cannot dlopen providers sanely).
# The glibc binary is built in rust:1.99.1-bookworm
# (glibc 2.36) so it runs on ubuntu 24.04 (2.39) — the host glibc may be
# newer than the container's, so a host build is not portable.
#
# Both --target-dir paths below are under the private receipt mount (/receipt),
# not the container's own /tmp, so the built artifacts survive the container's
# --rm and are reused as-is by scripts/build-release.sh, which supplies its own
# P11SCOPE_RECEIPT_WORK base, instead of building them a second time.
set -eu
cd "$(dirname "$0")/.."

ORACLE=scripts/fixtures/discover-manifest.jq
SOFTHSM_FUNCTION_RECORDS=68
# Official registry index digests: Ubuntu's pins remain the reviewed snapshots.
# Rust 1.99.1 index, unique linux/amd64 child and config bytes were read from
# registry-1.docker.io on 2026-10-24 and their SHA-256 values checked. These
# image identities do not establish a container build or workload result.
# Retain Ubuntu 24.04 and Alpine 3.22; changing a tag, index or selected
# platform must not silently change the qualification inputs.
DISCOVER_GLIBC_BUILD_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE=rust:1.99.1-bookworm@sha256:8bf7188ae46ad73b801c8d405eedc13ce63a7852b562885743a56890723549a8
DISCOVER_GLIBC_RUN_IMAGE=ubuntu:noble-20260810@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517
DISCOVER_GLIBC_RUN_PLATFORM_IMAGE=ubuntu:noble-20260810@sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316
DISCOVER_MUSL_IMAGE=rust:1.99.1-alpine3.22@sha256:731f64e16c12af70970d9a3655eecb1eecab4898352f09688a8e5ca2ab8b77c5
DISCOVER_MUSL_PLATFORM_IMAGE=rust:1.99.1-alpine3.22@sha256:6d199c50733bbd8f001c28042caeae57707725bc7843596a15ea476c300a0cbb
# Ubuntu 24.04's signed snapshot service freezes the complete apt dependency
# closure. Alpine has no equivalent archive snapshot, so every requested v3.22
# package is exact-versioned and restricted to the official main repository.
UBUNTU_APT_SNAPSHOT=20260810T000000Z
ALPINE_MAIN_REPOSITORY=https://dl-cdn.alpinelinux.org/alpine/v3.22/main

# Both container lanes assert the same two things: SoftHSM2 publishes exactly
# 68 function records, and the deterministic version-matrix manifest satisfies
# $ORACLE. `--self-test` runs those assertions unprivileged over synthetic
# manifests and requires every claimed field to refuse a mutation. It needs no
# docker, no network and no container image.
self_test() {
    command -v jq >/dev/null || { echo "jq required"; exit 1; }
    st_work=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-discover-selftest-XXXXXX")
    trap 'rm -rf "$st_work"' EXIT INT TERM
    python3 -I - "$st_work" "$ORACLE" "$SOFTHSM_FUNCTION_RECORDS" "$0" \
        scripts/matrix/Dockerfile <<'PY'
import copy
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

work, oracle, records = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
script_path, matrix_path = Path(sys.argv[4]), Path(sys.argv[5])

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
# The glibc runtime .deb mirror list: signed indexes only from the
# snapshot, .debs from archive.ubuntu.com with the snapshot as fallback
# (snapshot.ubuntu.com was too slow for the .debs on 2026-12-04), and one
# deb822 source whose only URI is that list. Each line exactly once.
DEB_MIRROR_PINS = (
    'snapshot_base="https://snapshot.ubuntu.com/ubuntu/$UBUNTU_APT_SNAPSHOT/"',
    'printf "%s\\tpriority:1\\ttype:index\\n" "$snapshot_base" > /etc/apt/discover-mirrors',
    'printf "%s\\tpriority:1\\ttype:deb\\n" http://archive.ubuntu.com/ubuntu/ >> /etc/apt/discover-mirrors',
    'printf "%s\\tpriority:2\\ttype:deb\\n" "$snapshot_base" >> /etc/apt/discover-mirrors',
    'printf "Types: deb\\nURIs: mirror+file:/etc/apt/discover-mirrors\\nSuites: noble noble-updates noble-backports noble-security\\nComponents: main universe restricted multiverse\\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\\n" > /etc/apt/discover.sources',
)
# The apt selector that reads only that source; it stands in for -S.
MIRROR_SELECTOR = "-o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=-"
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
PRODUCTION_CA_BOOTSTRAP = (
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null",
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy --no-install-recommends ca-certificates >/dev/null",
)
MATRIX_CA_BOOTSTRAP = (
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update ",
    "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends ca-certificates ",
)
# Pinned snapshot operations: the frozen selector (-S, or in the driver the
# snapshot-index mirror list above) plus the retry/timeout hardening, so the
# hardening cannot silently regress to a bare fetch.
PRODUCTION_SNAPSHOT_APT = (
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- update -q >/dev/null',
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null',
)
MATRIX_SNAPSHOT_APT = (
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" update ',
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" install -y --no-install-recommends softhsm2 ',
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
    'retry_fetch discover:glibc-apt-ca-certificates 1 0 600 -- '
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 '
    '-o Acquire::https::Timeout=300 install -qy --no-install-recommends '
    'ca-certificates >/dev/null',
    'retry_fetch discover:glibc-apt-snapshot-update 1 0 600 -- '
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 '
    '-o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources '
    '-o Dir::Etc::SourceParts=- update -q >/dev/null',
    'retry_fetch discover:glibc-apt-snapshot-install 1 0 600 -- '
    'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 '
    '-o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources '
    '-o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null',
)


def check_container_pins(script, matrix):
    try:
        production = script.split("\nPY\n", 1)[1].replace("\\\n", " ")
        declarations = script.split("    python3 -I -", 1)[0]
    except IndexError as error:
        raise ValueError("cannot isolate production shell after self-test heredoc") from error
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

    for pin in EXPECTED_PINS + DEB_MIRROR_PINS:
        if contract_source.count(pin) != 1:
            raise ValueError(f"missing or duplicated pin: {pin}")
    for word in ("/etc/apt/discover-mirrors", "/etc/apt/discover.sources"):
        pinned = sum(pin.count(word) for pin in DEB_MIRROR_PINS + PRODUCTION_SNAPSHOT_APT)
        if production.count(word) != pinned:
            raise ValueError(f"unpinned use of {word}")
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
    if "ARG UBUNTU_APT_SNAPSHOT=20260810T000000Z" not in matrix:
        raise ValueError("matrix apt snapshot is absent")
    # ubuntu:noble carries no trust store at all, and -S rewrites the archive to
    # HTTPS snapshot.ubuntu.com, so exactly one bare apt pair is permitted per
    # source: fetch ca-certificates and nothing else. Every other apt operation
    # must carry the snapshot selector (in the driver: the mirror-list
    # source whose indexes come only from the snapshot). Each allowed line
    # is stripped once, the
    # pinned snapshot operations must each appear exactly once, then any
    # surviving apt-get update/install without -S ahead of the subcommand is a
    # live operation -- options (-o ...) between apt-get and the subcommand do
    # not satisfy the selector.
    for label, text, allowed, snapshot, selector in (
        ("driver", production, PRODUCTION_CA_BOOTSTRAP, PRODUCTION_SNAPSHOT_APT,
         re.escape(MIRROR_SELECTOR)),
        ("matrix", normalized_matrix, MATRIX_CA_BOOTSTRAP, MATRIX_SNAPSHOT_APT,
         r"-S"),
    ):
        remainder = text
        for line in allowed:
            if remainder.count(line) != 1:
                raise ValueError(
                    f"{label} ca-certificates bootstrap is missing or duplicated: {line}"
                )
            remainder = remainder.replace(line, "", 1)
        for line in snapshot:
            if remainder.count(line) != 1:
                raise ValueError(
                    f"{label} snapshot apt operation is missing or duplicated: {line}"
                )
        for apt_match in re.finditer(
            r"\bapt-get\s+([^&;\n|]*?)\b(update|install)\b", remainder
        ):
            if not re.search(r"(?:^|\s)" + selector + r"(?:\s|$)", apt_match.group(1)):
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
    before, production = source.split("\nPY\n", 1)
    if old not in production:
        raise SystemExit(f"self-test mutation target absent: {old}")
    return before + "\nPY\n" + production.replace(old, new, 1)


pin_mutations = (
    (
        "indexes from the .deb mirror",
        mutate_production(
            script_source,
            'printf "%s\\tpriority:1\\ttype:index\\n" "$snapshot_base"',
            'printf "%s\\tpriority:1\\ttype:index\\n" http://archive.ubuntu.com/ubuntu/',
        ),
        matrix_source,
    ),
    (
        "snapshot .deb fallback dropped",
        mutate_production(
            script_source,
            'printf "%s\\tpriority:2\\ttype:deb\\n" "$snapshot_base" >> /etc/apt/discover-mirrors\n',
            "",
        ),
        matrix_source,
    ),
    (
        "extra .deb mirror",
        mutate_production(
            script_source,
            '>> /etc/apt/discover-mirrors\n',
            '>> /etc/apt/discover-mirrors\n'
            '  printf "%s\\ttype:index\\n" http://archive.ubuntu.com/ubuntu/ >> /etc/apt/discover-mirrors\n',
        ),
        matrix_source,
    ),
    (
        "mutable matrix base",
        script_source,
        matrix_source.replace(MATRIX_FROM, "FROM ubuntu:24.04"),
    ),
    (
        "live apt",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- update',
            "apt-get update",
        ),
        matrix_source,
    ),
    (
        "live matrix apt",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" update',
            "apt-get update",
            1,
        ),
    ),
    (
        "snapshot apt without retries",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- update -q >/dev/null',
            'apt-get -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- update -q >/dev/null',
        ),
        matrix_source,
    ),
    (
        "snapshot matrix apt without retries",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" update',
            'apt-get -S "$UBUNTU_APT_SNAPSHOT" update',
            1,
        ),
    ),
    (
        "added live apt with options",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null\n  apt-get -o Acquire::Retries=5 install -qy curl >/dev/null',
        ),
        matrix_source,
    ),
    (
        "snapshot apt reads the image sources too",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources install',
        ),
        matrix_source,
    ),
    (
        "added apt with only half the mirror selector",
        mutate_production(
            script_source,
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null\n  apt-get -o Dir::Etc::SourceList=/etc/apt/discover.sources install -qy curl >/dev/null',
        ),
        matrix_source,
    ),
    (
        "added live matrix apt with options",
        script_source,
        matrix_source.replace(
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" install -y --no-install-recommends softhsm2 \\\n',
            'apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" install -y --no-install-recommends softhsm2 \\\n    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends curl \\\n',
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
        "ca-certificates bootstrap widened to a second package",
        mutate_production(
            script_source,
            "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy --no-install-recommends ca-certificates >/dev/null",
            "apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy --no-install-recommends ca-certificates curl >/dev/null",
        ),
        matrix_source,
    ),
    (
        "ca-certificates bootstrap removed from the matrix",
        script_source,
        matrix_source.replace(
            "    && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends ca-certificates \\\n",
            "",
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
PY
    echo "verify-discover-containers self-test: OK"
    exit 0
}

[ "${1-}" != "--self-test" ] || { [ "$#" -eq 1 ] || exit 2; self_test; }

discover_usage() {
    echo "usage: $0 --self-test | [--jobs 1..16] --lane14-facts ABSENT_ARTIFACTS_FILE" >&2
    exit 2
}
DISCOVER_BUILD_JOBS=cargo-default
LANE14_FACTS=
DISCOVER_FACTS_SELECTED=0
while [ "$#" -gt 0 ]; do
    case $1 in
        --jobs)
            [ "$#" -ge 2 ] && [ "$DISCOVER_BUILD_JOBS" = cargo-default ] || discover_usage
            case $2 in
                [1-9]|1[0-6]) DISCOVER_BUILD_JOBS=$2 ;;
                *) discover_usage ;;
            esac
            shift 2
            ;;
        --lane14-facts)
            [ "$#" -ge 2 ] && [ "$DISCOVER_FACTS_SELECTED" -eq 0 ] || discover_usage
            LANE14_FACTS=$2
            DISCOVER_FACTS_SELECTED=1
            shift 2
            ;;
        *) discover_usage ;;
    esac
done
[ "$DISCOVER_FACTS_SELECTED" -eq 1 ] || discover_usage
LANE14_ARTIFACTS=${LANE14_FACTS%/*}
[ "${LANE14_FACTS##*/}" = discover.facts ] || exit 1
[ "${LANE14_ARTIFACTS##*/}" = artifacts ] || exit 1
[ -d "$LANE14_ARTIFACTS" ] && [ ! -L "$LANE14_ARTIFACTS" ] || exit 1
[ "$(stat -Lc %u:%a "$LANE14_ARTIFACTS")" = "$(id -u):700" ] || exit 1
[ ! -e "$LANE14_FACTS" ] && [ ! -L "$LANE14_FACTS" ] || exit 1
umask 077
: > "$LANE14_FACTS"
chmod 600 "$LANE14_FACTS"
LANE14_FACTS_ID=$(stat -Lc %d:%i "$LANE14_FACTS")
printf 'facts_identity\t%s\nstarted_utc\t%s\n' "$LANE14_FACTS_ID" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LANE14_FACTS"
printf 'build_jobs\t%s\n' "$DISCOVER_BUILD_JOBS" >> "$LANE14_FACTS"
# docker refuses a relative -v source, so the receipt mount must be absolute: a
# supplied base is required to be absolute (the sibling gates' contract) and the
# standalone default is rooted in a private 0700 directory on sticky /tmp rather
# than in the checkout, which root-owned container build output must not litter.
if [ -n "${P11SCOPE_RECEIPT_WORK:-}" ]; then
    case $P11SCOPE_RECEIPT_WORK in /*) ;; *) echo "P11SCOPE_RECEIPT_WORK must be absolute" >&2; exit 2 ;; esac
    DISCOVER_WORK=$P11SCOPE_RECEIPT_WORK/discover
else
    DISCOVER_WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-verify-XXXXXX")/target/discover
    echo "work root: $DISCOVER_WORK"
fi
(umask 077; mkdir -p "$DISCOVER_WORK")

TOKEN=$$
GLIBC_BUILD="p11scope-discover-glibc-build-$TOKEN"
GLIBC_RUN="p11scope-discover-glibc-run-$TOKEN"
MUSL_BUILD="p11scope-discover-musl-build-$TOKEN"
# Ownership follows creation. Each id stays empty until `docker create` returns
# one and an exact-id readback confirms it, so a lane that fails after its own
# container exists is still removed by the trap (Task 10 F5), while a name
# collision fails creation with nothing recorded and the trap deletes nothing:
# mutable names alone never authorize deletion.
GLIBC_BUILD_ID=
GLIBC_RUN_ID=
MUSL_BUILD_ID=
NETWORK_ID=
NETWORK_TOKEN=
NETWORK_NAME=
NETWORK_CREATE_ATTEMPTED=0
NETWORK_OWNER_LABEL=io.p11scope.discover.owner
LANE14_PREPARED_ADMITTED=0
facts_identity_valid() {
    [ ! -L "$LANE14_FACTS" ] &&
        [ "$(stat -Lc %d:%i "$LANE14_FACTS" 2>/dev/null)" = "$LANE14_FACTS_ID" ]
}
bind_prepared_ledger() {
    ledger=$LANE14_PREPARED_PREFIX.$1.ledger.sha256
    ledger_digest=$(sha256sum < "$ledger") || return 1
    facts_identity_valid || return 1
    printf 'prepared_%s_ledger\t%s\t%s\n' "$1" "${ledger##*/}" "${ledger_digest%% *}" >> "$LANE14_FACTS"
}

network_readback() {
    network_inspect=$(timeout --signal=TERM --kill-after=5s 30s \
        docker network inspect "$1") || return 1
    printf '%s\n' "$network_inspect" | jq -ce \
        --arg id "$1" --arg name "$NETWORK_NAME" \
        --arg label "$NETWORK_OWNER_LABEL" --arg owner "$NETWORK_TOKEN" '
        if length == 1 and .[0].Id == $id and .[0].Name == $name
           and .[0].Driver == "bridge" and .[0].Scope == "local"
           and .[0].Labels[$label] == $owner
        then .[0] | {id: .Id, name: .Name, driver: .Driver, scope: .Scope,
                     owner: .Labels[$label], ipam: .IPAM}
        else error("network identity or owner mismatch") end'
}

cleanup_network() {
    [ "$NETWORK_CREATE_ATTEMPTED" -eq 1 ] || return 0
    # A create may succeed in the daemon without delivering its reply. Only
    # this run's random label can recover that identity; a mutable name cannot.
    network_candidates=$(timeout --signal=TERM --kill-after=5s 30s \
        docker network ls --no-trunc --filter "label=$NETWORK_OWNER_LABEL=$NETWORK_TOKEN" \
        --format '{{.ID}}') || return 1
    if [ -z "$network_candidates" ]; then
        # If a verified identity was retained, query it as well: absence of a
        # matching label alone must not hide a still-existing network.
        [ -z "$NETWORK_ID" ] || {
            network_remaining=$(timeout --signal=TERM --kill-after=5s 30s \
                docker network ls --no-trunc --filter "id=$NETWORK_ID" --format '{{.ID}}') || return 1
            [ -z "$network_remaining" ] || return 1
        }
        return 0
    fi
    case $network_candidates in *[!0-9a-f]*) echo "ambiguous owned network identities" >&2; return 1 ;; esac
    [ "${#network_candidates}" -eq 64 ] || return 1
    [ -z "$NETWORK_ID" ] || [ "$NETWORK_ID" = "$network_candidates" ] || return 1
    network_provenance=$(network_readback "$network_candidates") || return 1
    # Lost receipt custody fails the lane, but must not strand a network whose
    # ownership was independently authenticated above.
    network_record_status=0
    if facts_identity_valid; then
        printf 'network_cleanup_identity\t%s\nnetwork_cleanup_provenance\t%s\n' \
            "$network_candidates" "$network_provenance" >> "$LANE14_FACTS" || network_record_status=1
    else
        network_record_status=1
    fi
    timeout --signal=TERM --kill-after=5s 30s \
        docker network rm "$network_candidates" >/dev/null || return 1
    network_remaining=$(timeout --signal=TERM --kill-after=5s 30s \
        docker network ls --no-trunc --filter "id=$network_candidates" --format '{{.ID}}') || return 1
    [ -z "$network_remaining" ] && [ "$network_record_status" -eq 0 ]
}

cleanup() {
    status=$?
    trap - EXIT INT TERM
    for owned_id in "$GLIBC_BUILD_ID" "$GLIBC_RUN_ID" "$MUSL_BUILD_ID"; do
        [ -z "$owned_id" ] || timeout --signal=TERM --kill-after=5s 30s \
            docker rm -f "$owned_id" >/dev/null 2>&1 || status=1
    done
    for owned_id in "$GLIBC_BUILD_ID" "$GLIBC_RUN_ID" "$MUSL_BUILD_ID"; do
        [ -z "$owned_id" ] || if docker inspect "$owned_id" >/dev/null 2>&1; then status=1; fi
    done
    if cleanup_network; then network_cleanup_status=0;
    else network_cleanup_status=1; status=1; fi
    # Final verification follows every owned-container cleanup attempt, even
    # when cleanup failed. Successful verification cannot erase that failure.
    if [ "$LANE14_PREPARED_ADMITTED" -eq 1 ]; then
        if "$LANE14_PYTHON" -I scripts/prepared-dependency-evidence.py recheck \
            --prefix "$LANE14_PREPARED_PREFIX"; then
            recheck_status=0
        else
            recheck_status=$?
            status=1
        fi
    fi
    if ! facts_identity_valid; then
        status=1
    else
        printf 'network_cleanup_status\t%s\n' "$network_cleanup_status" >> "$LANE14_FACTS" || status=1
        if [ "$LANE14_PREPARED_ADMITTED" -eq 1 ]; then
            printf 'prepared_recheck_status\t%s\n' "$recheck_status" >> "$LANE14_FACTS" || status=1
            if [ "$recheck_status" -eq 0 ]; then bind_prepared_ledger final || status=1; fi
        fi
        printf 'cleanup_query\tcontainers-absent\nended_utc\t%s\nchild_exit\t%s\n' \
            "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$status" >> "$LANE14_FACTS" || status=1
        sync -f "$LANE14_FACTS" 2>/dev/null || status=1
    fi
    exit "$status"
}
. scripts/cleanup-traps.sh
. scripts/fetch-retry.sh

# Resolve only the selected installed tools; preparation and acquisition belong
# outside this sealed caller. The helper retains these identities for recheck.
. scripts/prepared-dependency-tools.sh
LANE14_PYTHON=$(command -v python3) || exit 77
LANE14_RUSTUP=$(command -v rustup) || exit 77
p11scope_prepared_tools_select "$LANE14_PYTHON" "$LANE14_RUSTUP" || exit 77
LANE14_PYTHON=$P11SCOPE_PREPARED_PYTHON
LANE14_RUSTUP=$P11SCOPE_PREPARED_RUSTUP
LANE14_STABLE_CARGO=$P11SCOPE_PREPARED_STABLE_CARGO
LANE14_STABLE_RUSTC=$P11SCOPE_PREPARED_STABLE_RUSTC
LANE14_BPF_CARGO=$P11SCOPE_PREPARED_BPF_CARGO
LANE14_BPF_RUSTC=$P11SCOPE_PREPARED_BPF_RUSTC
# `realpath -e`, not `readlink -f`: build-release runs this lane under a sealed
# PATH whose tool set includes realpath and NOT readlink, so readlink here fails
# with "not found" only in the release driver and never in a standalone run. The
# artifacts directory is already required to exist and not be a symlink above, so
# -e is exact rather than merely equivalent.
LANE14_PREPARED_PREFIX=$(realpath -e "$LANE14_ARTIFACTS") || exit 77
LANE14_PREPARED_PREFIX=$LANE14_PREPARED_PREFIX/discover.prepared
"$LANE14_PYTHON" -I scripts/prepared-dependency-evidence.py capture \
    --prefix "$LANE14_PREPARED_PREFIX" \
    --stable-cargo "$LANE14_STABLE_CARGO" --stable-rustc "$LANE14_STABLE_RUSTC" \
    --bpf-cargo "$LANE14_BPF_CARGO" --bpf-rustc "$LANE14_BPF_RUSTC" || exit 77
LANE14_PREPARED_ADMITTED=1
bind_prepared_ledger initial || exit 77

# Prints the immutable id of a newly created container, refusing anything the
# daemon does not hand back under that exact id. The caller records the id
# before `docker start`, so cleanup authority is never held over a name.
create_owned() {
    owned=$(timeout --signal=TERM --kill-after=5s 60s docker create "$@")
    [ -n "$owned" ] || { echo "docker create returned no container id" >&2; exit 1; }
    readback=$(timeout --signal=TERM --kill-after=5s 30s docker inspect -f '{{.Id}}' "$owned")
    [ "$readback" = "$owned" ] || { echo "container id readback mismatch" >&2; exit 1; }
    printf '%s\n' "$owned"
}

create_discover_network() {
    NETWORK_TOKEN=$("$LANE14_PYTHON" -I -c 'import secrets; print(secrets.token_hex(16))') || return 1
    NETWORK_NAME=p11scope-discover-network-$NETWORK_TOKEN
    facts_identity_valid || return 1
    printf 'network_requested_name\t%s\nnetwork_owner_label\t%s=%s\n' \
        "$NETWORK_NAME" "$NETWORK_OWNER_LABEL" "$NETWORK_TOKEN" >> "$LANE14_FACTS" || return 1
    NETWORK_CREATE_ATTEMPTED=1
    # Run in the parent shell so the cleanup trap knows creation was attempted,
    # including failed/interrupted commands whose network id never arrived.
    network_created_id=$(timeout --signal=TERM --kill-after=5s 60s \
        docker network create --driver bridge --label "$NETWORK_OWNER_LABEL=$NETWORK_TOKEN" \
        "$NETWORK_NAME") || return $?
    case $network_created_id in *[!0-9a-f]*) return 1 ;; esac
    [ "${#network_created_id}" -eq 64 ] || return 1
    network_provenance=$(network_readback "$network_created_id") || return 1
    NETWORK_ID=$network_created_id
    facts_identity_valid || return 1
    printf 'network_identity\t%s\nnetwork_provenance\t%s\n' \
        "$NETWORK_ID" "$network_provenance" >> "$LANE14_FACTS"
}

# Keep the index pins above as the recorded supply-chain identities. Pull and
# create use the statically recorded linux/amd64 manifests directly, so the
# driver does not need a live manifest-resolution operation. Registry reads
# are the lane's only unpinned transport: a Hub 429/5xx or daemon hiccup
# fails fast, so each pull runs retried through the shared fetch helper
# (three bounded attempts with a backoff and a typed refusal naming the
# pull); the pulled identity never changes.
retry_fetch discover:glibc-run-pull 3 30 300 -- \
    docker pull -q "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE"
retry_fetch discover:glibc-build-pull 3 30 300 -- \
    docker pull -q "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE"
retry_fetch discover:musl-pull 3 30 300 -- \
    docker pull -q "$DISCOVER_MUSL_PLATFORM_IMAGE"

# Vendored so container builds need no network (sandbox git quirks).
# The vendor config is rewritten with absolute /src paths because it is
# copied into $CARGO_HOME inside the containers.
mkdir -p "$DISCOVER_WORK/vendor"
RUSTC="$LANE14_STABLE_RUSTC" timeout --signal=TERM --kill-after=5s 600s \
    "$LANE14_STABLE_CARGO" vendor --locked --offline --respect-source-config \
    "$DISCOVER_WORK/vendor/src" > "$DISCOVER_WORK/vendor/config.toml"
sed 's|directory = ".*"|directory = "/receipt/vendor/src"|' \
    "$DISCOVER_WORK/vendor/config.toml" > "$DISCOVER_WORK/vendor/config.container.toml"

# Docker chooses a free subnet for this per-run bridge. In particular, avoid
# inheriting docker0's fixed subnet when it overlaps the host's DNS route.
create_discover_network

echo "=== glibc: build in $DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE, run in $DISCOVER_GLIBC_RUN_PLATFORM_IMAGE ==="
set --
if [ "$DISCOVER_BUILD_JOBS" != cargo-default ]; then
    # Explicit values, rather than inherited host environment, cross into
    # these two owned build containers. The runtime-only container needs none.
    set -- -e "CARGO_BUILD_JOBS=$DISCOVER_BUILD_JOBS"
fi
GLIBC_BUILD_ID=$(create_owned --name "$GLIBC_BUILD" \
    --network "$NETWORK_ID" \
    --platform linux/amd64 "$@" -v "$PWD:/src:ro" -v "$DISCOVER_WORK:/receipt" -w /src \
    "$DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE" sh -ec '
  export CARGO_HOME=/tmp/cargo
  mkdir -p /tmp/cargo && cp /receipt/vendor/config.container.toml /tmp/cargo/config.toml
  cargo build --locked --release -p p11scope-discover --offline --target-dir /receipt/glibc-build
  # The build runs as container root, so its tree lands root-owned on the
  # receipt mount. Hand it to the mount owner (the calling user) while still
  # root, or a mode-strict receipt cannot normalize this work root.
  chown -R "$(stat -c %u:%g /receipt)" /receipt/glibc-build')
printf 'container_glibc_build\t%s\n' "$GLIBC_BUILD_ID" >> "$LANE14_FACTS"
timeout --signal=TERM --kill-after=5s 600s docker start -a "$GLIBC_BUILD_ID"
GLIBC_RUN_ID=$(create_owned --name "$GLIBC_RUN" \
    --network "$NETWORK_ID" \
    --platform linux/amd64 -e UBUNTU_APT_SNAPSHOT="$UBUNTU_APT_SNAPSHOT" \
    -v "$PWD:/src:ro" \
    -v "$DISCOVER_WORK/glibc-build/release/p11scope-discover:/usr/local/bin/p11scope-discover:ro" \
    "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE" sh -ec '
  # Apt keeps its native per-file retries; the helper adds the total
  # timeout backstop plus the typed refusal (attempts=1: no outer
  # retry on top of native recovery).
  . /src/scripts/fetch-retry.sh
  retry_fetch discover:glibc-apt-update 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null
  retry_fetch discover:glibc-apt-ca-certificates 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy --no-install-recommends ca-certificates >/dev/null
  # Snapshot indexes, .debs from a second source. On 2026-12-04
  # snapshot.ubuntu.com answered about 10 s per request: the snapshot
  # install ran 1088s and still failed. So the two snapshot operations
  # read only discover.sources (SourceParts=- drops the image sources),
  # whose one URI is this apt mirror list. The signed indexes come only
  # from the 20260810 snapshot (type:index), so apt picks exactly the same
  # versions as with -S. Each .deb is fetched from archive.ubuntu.com
  # first (same pool paths) and apt checks it against the SHA256 in those
  # snapshot indexes, so the bytes are identical; a file the archive no
  # longer has (a superseded -updates version) falls back to the snapshot.
  # Suites and components are copied from the image ubuntu.sources; when
  # the base image changes, copy them again (and the self-test pins).
  snapshot_base="https://snapshot.ubuntu.com/ubuntu/$UBUNTU_APT_SNAPSHOT/"
  printf "%s\tpriority:1\ttype:index\n" "$snapshot_base" > /etc/apt/discover-mirrors
  printf "%s\tpriority:1\ttype:deb\n" http://archive.ubuntu.com/ubuntu/ >> /etc/apt/discover-mirrors
  printf "%s\tpriority:2\ttype:deb\n" "$snapshot_base" >> /etc/apt/discover-mirrors
  printf "Types: deb\nURIs: mirror+file:/etc/apt/discover-mirrors\nSuites: noble noble-updates noble-backports noble-security\nComponents: main universe restricted multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n" > /etc/apt/discover.sources
  retry_fetch discover:glibc-apt-snapshot-update 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- update -q >/dev/null
  retry_fetch discover:glibc-apt-snapshot-install 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 -o Dir::Etc::SourceList=/etc/apt/discover.sources -o Dir::Etc::SourceParts=- install -qy gcc jq softhsm2 util-linux >/dev/null
  run_discover() {
    setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
      p11scope-discover "$@"
  }
  run_discover --module /usr/lib/softhsm/libsofthsm2.so -o /tmp/m.json
  n=$(grep -c "\"name\": \"C_" /tmp/m.json)
  test "$n" = 68 || { echo "expected 68 function records, got $n"; exit 1; }
  gcc -shared -fPIC -DLEGACY_MAJOR=2 -DLEGACY_MINOR=40 -DMATRIX_INTERFACES=1 \
      -o /tmp/matrix.so /src/crates/discover/tests/fixture/version_matrix.c
  run_discover --module /tmp/matrix.so -o /tmp/matrix.json
  jq -e -f /src/scripts/fixtures/discover-manifest.jq /tmp/matrix.json >/dev/null
  echo "ubuntu glibc: SoftHSM 68 + fixture 68/92/104 + alternate/null names OK"')
printf 'container_glibc_run\t%s\n' "$GLIBC_RUN_ID" >> "$LANE14_FACTS"
# Container cap = the budgets of the four apt fetches inside it, 4 x (600s
# timeout + 30s fetch-retry kill grace) = 2520s, plus 300s for the SoftHSM
# and fixture runs: 2820s. It must stay at least the total of the inner
# fetch budgets, so a slow fetch ends in its own typed refusal naming the
# stage instead of an anonymous container kill
# (tests/python/test_release_timeout_budget.py checks this for every
# container here). The cap used to be 300s: on 2026-12-04
# snapshot.ubuntu.com was slow (503s, about 10 s per request), the
# snapshot index update alone took 351s, and the 300s cap killed the
# container and the release package build at build:discover.
timeout --signal=TERM --kill-after=5s 2820s docker start -a "$GLIBC_RUN_ID"

echo "=== musl-dynamic: build + run in $DISCOVER_MUSL_PLATFORM_IMAGE ==="
MUSL_BUILD_ID=$(create_owned --name "$MUSL_BUILD" \
    --network "$NETWORK_ID" \
    --platform linux/amd64 "$@" -e ALPINE_MAIN_REPOSITORY="$ALPINE_MAIN_REPOSITORY" \
    -v "$PWD:/src:ro" -v "$DISCOVER_WORK:/receipt" -w /src \
    "$DISCOVER_MUSL_PLATFORM_IMAGE" sh -ec '
  # Base is Alpine 3.22 (apk v2), matching the pinned v3.22 repository.
  # No --no-deps: apk v2 has no such option. Exclusivity comes from the
  # exact-versioned closure below plus the single pinned repository, and
  # the host verifies the recorded installed set equals the approved
  # 42-package closure, so no solver-pulled extra can slip in. The fetch
  # runs through the shared fetch helper (three attempts with a backoff
  # and a typed refusal; apk has no native retry flag, and the 600s
  # container bound covers the attempts, so no per-attempt timeout).
  . /src/scripts/fetch-retry.sh
  retry_fetch discover:musl-apk 3 30 0 -- \
      apk --no-cache --repositories-file /dev/null \
      --repository "$ALPINE_MAIN_REPOSITORY" add -q \
      binutils=2.44-r3 file=5.46-r2 gcc=14.2.0-r6 \
      gmp=6.3.0-r3 isl26=0.26-r1 jansson=2.14.1-r0 \
      jq=1.8.2-r0 libatomic=14.2.0-r6 libcap-ng=0.8.5-r0 \
      libcrypto3=3.5.9-r0 libgcc=14.2.0-r6 libgomp=14.2.0-r6 \
      libmagic=5.46-r2 libncursesw=6.5_p20250503-r0 libstdc++=14.2.0-r6 \
      mpc1=1.3.1-r1 mpfr4=4.2.1_p1-r0 musl=1.2.5-r13 \
      musl-dev=1.2.5-r13 ncurses-terminfo-base=6.5_p20250503-r0 oniguruma=6.9.10-r0 \
      readline=8.2.13-r1 setpriv=2.41.6-r1 softhsm=2.6.1-r6 \
      sqlite=3.49.2-r1 sqlite-libs=3.49.2-r1 zlib=1.3.2-r1 \
      zstd-libs=1.5.7-r0
  apk info -v 2>/dev/null | sort > /receipt/musl-apk-info.txt
  cat /receipt/musl-apk-info.txt
  chown "$(stat -c %u:%g /receipt)" /receipt/musl-apk-info.txt
  export CARGO_HOME=/tmp/cargo
  mkdir -p /tmp/cargo && cp /receipt/vendor/config.container.toml /tmp/cargo/config.toml
  export RUSTFLAGS="-C target-feature=-crt-static"
  cargo build --locked --release -p p11scope-discover --offline --target-dir /receipt/musl-build
  # Same root-ownership handover as the glibc build above.
  chown -R "$(stat -c %u:%g /receipt)" /receipt/musl-build
  file /receipt/musl-build/release/p11scope-discover | grep -q "dynamically linked" \
      || { echo "helper is NOT dynamic"; exit 1; }
  ldd /receipt/musl-build/release/p11scope-discover
  # /receipt is the private 0700 receipt mount, which uid 65534 cannot traverse,
  # so the dropped-privilege runner gets the helper from a 0755 directory --
  # exactly where the glibc lane bind-mounts its own binary. Same file, same
  # dynamic links: `file` and `ldd` above still check the built artifact itself.
  install -m 0755 /receipt/musl-build/release/p11scope-discover /usr/local/bin/p11scope-discover
  run_discover() {
    setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
      p11scope-discover "$@"
  }
  run_discover --module /usr/lib/softhsm/libsofthsm2.so -o /tmp/m.json
  n=$(grep -c "\"name\": \"C_" /tmp/m.json)
  test "$n" = 68 || { echo "expected 68 function records, got $n"; exit 1; }
  gcc -shared -fPIC -DLEGACY_MAJOR=2 -DLEGACY_MINOR=40 -DMATRIX_INTERFACES=1 \
      -o /tmp/matrix.so /src/crates/discover/tests/fixture/version_matrix.c
  run_discover --module /tmp/matrix.so -o /tmp/matrix.json
  jq -e -f /src/scripts/fixtures/discover-manifest.jq /tmp/matrix.json >/dev/null
  echo "alpine musl-dynamic: SoftHSM 68 + fixture 68/92/104 + alternate/null names OK"')
printf 'container_musl_build\t%s\n' "$MUSL_BUILD_ID" >> "$LANE14_FACTS"
timeout --signal=TERM --kill-after=5s 600s docker start -a "$MUSL_BUILD_ID"

# The Alpine solver must leave exactly the approved closure: any unlisted
# dependency pulled from the live v3.22 repository fails here. The recorded
# set is bound into the receipt alongside the lane facts.
[ -f "$DISCOVER_WORK/musl-apk-info.txt" ] || { echo "musl apk info missing" >&2; exit 1; }
cat > "$DISCOVER_WORK/musl-apk-expected.txt" <<'EOF'
alpine-baselayout-3.7.0-r0
alpine-baselayout-data-3.7.0-r0
alpine-keys-2.5-r0
alpine-release-3.22.7-r0
apk-tools-2.14.12-r0
binutils-2.44-r3
busybox-1.37.0-r20
busybox-binsh-1.37.0-r20
ca-certificates-20261020-r0
ca-certificates-bundle-20261020-r0
file-5.46-r2
gcc-14.2.0-r6
gmp-6.3.0-r3
isl26-0.26-r1
jansson-2.14.1-r0
jq-1.8.2-r0
libapk2-2.14.12-r0
libatomic-14.2.0-r6
libcap-ng-0.8.5-r0
libcrypto3-3.5.9-r0
libgcc-14.2.0-r6
libgomp-14.2.0-r6
libmagic-5.46-r2
libncursesw-6.5_p20250503-r0
libssl3-3.5.9-r0
libstdc++-14.2.0-r6
mpc1-1.3.1-r1
mpfr4-4.2.1_p1-r0
musl-1.2.5-r13
musl-dev-1.2.5-r13
musl-utils-1.2.5-r13
ncurses-terminfo-base-6.5_p20250503-r0
oniguruma-6.9.10-r0
readline-8.2.13-r1
scanelf-1.3.8-r1
setpriv-2.41.6-r1
softhsm-2.6.1-r6
sqlite-3.49.2-r1
sqlite-libs-3.49.2-r1
ssl_client-1.37.0-r20
zlib-1.3.2-r1
zstd-libs-1.5.7-r0
EOF
cmp -s "$DISCOVER_WORK/musl-apk-expected.txt" "$DISCOVER_WORK/musl-apk-info.txt" \
    || { echo "unexpected Alpine installed set" >&2; exit 1; }
cp "$DISCOVER_WORK/musl-apk-info.txt" "$LANE14_ARTIFACTS/discover.musl-apk-info.txt"
chmod 600 "$LANE14_ARTIFACTS/discover.musl-apk-info.txt"
musl_apk_hash=$(sha256sum < "$LANE14_ARTIFACTS/discover.musl-apk-info.txt") || exit 1
facts_identity_valid || exit 1
printf 'musl_apk_info_sha256\t%s\n' "${musl_apk_hash%% *}" >> "$LANE14_FACTS"

echo "=== container verification: ALL OK ==="
printf 'oracle\tsofthsm-68-and-fixture-68-92-104\n' >> "$LANE14_FACTS"
