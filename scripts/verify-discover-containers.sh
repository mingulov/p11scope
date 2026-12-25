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
# On 2026-12-25 the registry had no image for the release compiler 1.101.0, so
# the helper is still built with 1.99.1. Our crates declare 1.101, which that
# cargo refuses without --ignore-rust-version. With the new images: move the
# four pins and drop the flag from both builds.
# Retain Ubuntu 24.04 and Alpine 3.22; changing a tag, index or selected
# platform must not silently change the qualification inputs.
DISCOVER_GLIBC_BUILD_IMAGE=rust:1.99.1-bookworm@sha256:48b7f435b8fc6378ce43b44f15e3a47fd8919b2825f835c39bd4bd3da50af5b8
DISCOVER_GLIBC_BUILD_PLATFORM_IMAGE=rust:1.99.1-bookworm@sha256:8bf7188ae46ad73b801c8d405eedc13ce63a7852b562885743a56890723549a8
DISCOVER_GLIBC_RUN_IMAGE=ubuntu:noble-20260810@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517
DISCOVER_GLIBC_RUN_PLATFORM_IMAGE=ubuntu:noble-20260810@sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316
DISCOVER_MUSL_IMAGE=rust:1.99.1-alpine3.22@sha256:731f64e16c12af70970d9a3655eecb1eecab4898352f09688a8e5ca2ab8b77c5
DISCOVER_MUSL_PLATFORM_IMAGE=rust:1.99.1-alpine3.22@sha256:6d199c50733bbd8f001c28042caeae57707725bc7843596a15ea476c300a0cbb
# Ubuntu 24.04's signed snapshot service freezes the complete apt dependency
# closure for the package-preview clang-18 install (a release build input),
# which shares this pin. The check/test containers (the glibc runtime
# container below and scripts/matrix/Dockerfile) do not use it: they install
# current noble packages from the live archive. Alpine has no equivalent archive
# snapshot, so every requested v3.22 package is exact-versioned and
# restricted to the official main repository.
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
    python3 -I scripts/verify_discover_containers_selftest.py "$st_work" "$ORACLE" "$SOFTHSM_FUNCTION_RECORDS" "$0" \
        scripts/matrix/Dockerfile
# SELFTEST_PRODUCTION_BEGIN
    # Everything after this marker is the pinned production lane. The
    # self-test oracle and the release timeout-budget suite split the
    # driver here: the marker must immediately follow the self-test
    # invocation above, and every line after it is scanned.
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
  cargo build --locked --release --ignore-rust-version -p p11scope-discover --offline --target-dir /receipt/glibc-build
  # The build runs as container root, so its tree lands root-owned on the
  # receipt mount. Hand it to the mount owner (the calling user) while still
  # root, or a mode-strict receipt cannot normalize this work root.
  chown -R "$(stat -c %u:%g /receipt)" /receipt/glibc-build')
printf 'container_glibc_build\t%s\n' "$GLIBC_BUILD_ID" >> "$LANE14_FACTS"
timeout --signal=TERM --kill-after=5s 600s docker start -a "$GLIBC_BUILD_ID"
GLIBC_RUN_ID=$(create_owned --name "$GLIBC_RUN" \
    --network "$NETWORK_ID" \
    --platform linux/amd64 \
    -v "$PWD:/src:ro" \
    -v "$DISCOVER_WORK/glibc-build/release/p11scope-discover:/usr/local/bin/p11scope-discover:ro" \
    "$DISCOVER_GLIBC_RUN_PLATFORM_IMAGE" sh -ec '
  # This is a runtime check, not a shipped image: it installs current
  # noble packages from the live archive (the image sources:
  # archive.ubuntu.com noble, noble-updates, noble-backports and
  # security.ubuntu.com noble-security), not the 20260810 snapshot.
  # snapshot.ubuntu.com was failing on 2026-12-04 (503s, about 10 s per
  # request), and exact versions are not needed to check that discover
  # reads SoftHSM2 and the fixture. Apt keeps its native per-file retries;
  # the helper adds the total timeout backstop plus the typed refusal
  # (attempts=1: no outer retry on top of native recovery).
  . /src/scripts/fetch-retry.sh
  retry_fetch discover:glibc-apt-update 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -q >/dev/null
  retry_fetch discover:glibc-apt-install 1 0 600 -- \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -qy gcc jq softhsm2 util-linux >/dev/null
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
# Container cap = the budgets of the two apt fetches inside it, 2 x (600s
# timeout + 30s fetch-retry kill grace) = 1260s, plus 300s for the SoftHSM
# and fixture runs: 1560s. It must stay at least the total of the inner
# fetch budgets, so a slow fetch ends in its own typed refusal naming the
# stage instead of an anonymous container kill
# (tests/python/test_release_timeout_budget.py checks this for every
# container here). The cap used to be 300s under four 600s fetches: on
# 2026-12-04 snapshot.ubuntu.com was slow (503s, about 10 s per request),
# its index update alone took 351s, and the 300s cap killed the container
# and the release package build at build:discover.
timeout --signal=TERM --kill-after=5s 1560s docker start -a "$GLIBC_RUN_ID"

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
      sqlite=3.49.2-r2 sqlite-libs=3.49.2-r2 zlib=1.3.2-r1 \
      zstd-libs=1.5.7-r0
  apk info -v 2>/dev/null | sort > /receipt/musl-apk-info.txt
  cat /receipt/musl-apk-info.txt
  chown "$(stat -c %u:%g /receipt)" /receipt/musl-apk-info.txt
  export CARGO_HOME=/tmp/cargo
  mkdir -p /tmp/cargo && cp /receipt/vendor/config.container.toml /tmp/cargo/config.toml
  export RUSTFLAGS="-C target-feature=-crt-static"
  cargo build --locked --release --ignore-rust-version -p p11scope-discover --offline --target-dir /receipt/musl-build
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
sqlite-3.49.2-r2
sqlite-libs-3.49.2-r2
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
