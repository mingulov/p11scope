#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# r/PKI demo: which program called my token? Make a SoftHSM token, run three
# callers (pkcs11-tool sign, a python3 sign script, openssl via
# pkcs11-provider), then show `inventory --system` naming each program and
# `profile --pid` counts for the python caller.
#
#   scripts/demo.sh [--observer BIN] [--duration SECS] [--keep] [--help]
#
# Flow: probe the SoftHSM and pkcs11-provider paths (Debian and Fedora
# layouts, never one hard-coded path), init a throwaway token with one RSA
# key, start the three callers, run a system inventory capture, print its
# concise text, run a profile capture on the python caller, print that, and
# check the typed inventory joins each caller executable to SoftHSM by an
# edge row. Removes its token and callers afterwards unless --keep. Exit 2
# before any capture when a tool or module is missing, exit 1 when a
# capture or a name check fails.
set -eu

OBSERVER=p11scope
DURATION=30
PROFILE_SECS=15
KEEP=0

usage() {
    echo "usage: $0 [--observer BIN] [--duration SECS] [--keep] [--help]" >&2
    exit 2
}

# kill_loop PID: stop a driver loop and the signer child it started.
# Children first: killing the loop first would orphan a mid-sign child
# onto init, out of reach. No-op on an empty pid.
kill_loop() {
    [ -n "$1" ] || return 0
    pkill -TERM -P "$1" 2>/dev/null || true
    kill -TERM "$1" 2>/dev/null || true
    sleep 1
    pkill -KILL -P "$1" 2>/dev/null || true
    kill -KILL "$1" 2>/dev/null || true
    wait "$1" 2>/dev/null || true
    return 0
}

# Plain ifs: an && chain that ends false would trip set -e inside the trap
# and flip a PASS to exit 1. Defined up here so --self-test can drive the
# production wiring; the EXIT/INT/TERM traps arm it further below.
cleanup() {
    kill_loop "$TOOLLOOP"
    kill_loop "$SSLLOOP"
    kill_loop "$PYPID"
    if [ "$KEEP" -eq 0 ]; then
        if [ -n "$OUT" ]; then rm -rf "$OUT" || true; fi
    fi
    return 0
}

# check_inventory_names JSON NAME...: every expected caller executable
# must join the SoftHSM module by a typed edge row in inventory.json.
# A bare name anywhere in the concise text proves nothing (diagnostics,
# gaps and other modules' lines all carry names), so the text grep is
# not the authority. Fail closed: unreadable JSON, a missing SoftHSM
# module, or a name with no joining edge all refuse.
check_inventory_names() {
    json=$1; shift
    [ -f "$json" ] || { echo "demo: inventory JSON missing: $json" >&2; return 1; }
    python3 -I - "$json" "$@" <<'CHECKPYEOF' || return 1
import json
import os
import sys


def refuse(detail):
    print(f"demo: refusing inventory names: {detail}", file=sys.stderr)
    sys.exit(1)


path, expected = sys.argv[1], sys.argv[2:]
try:
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
except (OSError, ValueError) as error:
    refuse(f"inventory JSON unreadable: {error}")
if not isinstance(doc, dict):
    refuse("inventory JSON is not an object")
modules, callers, edges = (doc.get("modules"), doc.get("callers"),
                           doc.get("edges"))
if not all(isinstance(node, list) for node in (modules, callers, edges)):
    refuse("inventory JSON lacks modules/callers/edges arrays")
softhsm = {module["id"] for module in modules
           if isinstance(module, dict)
           and any(isinstance(seen, str) and "libsofthsm2" in seen
                   for seen in module.get("paths", []))}
if not softhsm:
    refuse("no SoftHSM module in inventory JSON")


def exename(caller):
    image = caller.get("image") or {}
    exe = image.get("exe") or {}
    seen = exe.get("path")
    if not isinstance(seen, str):
        return None
    if seen.endswith(" (deleted)"):
        seen = seen[:-len(" (deleted)")]
    return os.path.basename(seen) or None


names = {caller["id"]: exename(caller) for caller in callers
         if isinstance(caller, dict) and "id" in caller}
failed = False
for want in expected:
    joined = any(isinstance(edge, dict)
                 and edge.get("module") in softhsm
                 and names.get(edge.get("caller")) == want
                 for edge in edges)
    if joined:
        print(f"demo: inventory joins {want} to SoftHSM", file=sys.stderr)
    else:
        print(f"demo: inventory never joins {want} to SoftHSM",
              file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)
CHECKPYEOF
}

# The typed inventory must join each caller program to the SoftHSM
# module by an edge row. Expected names resolve from the same PATH
# lookup that starts the callers (python3 can be python3.14 on disk),
# so the join matches the exact started executables. This is the
# production tail: the demo ends with its bare call at the file end,
# so the verdict IS the demo's verdict, and --self-test drives this
# same function with stub PATH tools and crafted outputs.
verify_inventory_names() {
    PYEXE=$(basename "$(readlink -f "$(command -v python3)")") \
        || { echo "demo: cannot resolve the python3 executable" >&2; exit 2; }
    TOOLEXE=$(basename "$(readlink -f "$(command -v pkcs11-tool)")") \
        || { echo "demo: cannot resolve the pkcs11-tool executable" >&2; exit 2; }
    SSLEXE=$(basename "$(readlink -f "$(command -v openssl)")") \
        || { echo "demo: cannot resolve the openssl executable" >&2; exit 2; }
    if ! check_inventory_names "$OUT/inventory.json" "$SSLEXE" "$TOOLEXE" "$PYEXE"; then
        echo "demo: the SoftHSM line reads:" >&2
        grep -F "libsofthsm2" "$OUT/inventory.txt" >&2 || true
        echo "demo: $OUT holds inventory.json and the caller logs" >&2
        exit 1
    fi
    echo "demo: PASS: inventory joins $SSLEXE, $TOOLEXE and $PYEXE to SoftHSM" >&2
}

# write_verify_case DIR ID...: self-test helper (not production) writing
# one crafted OUT with the SoftHSM module, the three named callers and
# edges for exactly the given caller ids.
write_verify_case() {
    vdir=$1; shift
    mkdir -p "$vdir"
    {
        printf '{"modules": [{"id": "m0", "paths": ["/s/libsofthsm2.so"]}],\n'
        printf ' "callers": [{"id": "c0", "image": {"exe": {"path": "/usr/bin/openssl"}}},\n'
        printf '             {"id": "c1", "image": {"exe": {"path": "/usr/bin/pkcs11-tool"}}},\n'
        printf '             {"id": "c2", "image": {"exe": {"path": "/usr/bin/%s"}}}],\n' \
            "$PYEXE_RESOLVED"
        printf ' "edges": ['
        vsep=""
        for vvid in c0 c1 c2; do
            case " $* " in
                *" $vvid "*) printf '%s{"caller": "%s", "module": "m0"}' "$vsep" "$vvid"; vsep=", ";;
            esac
        done
        printf ']}\n'
    } > "$vdir/inventory.json"
    printf 'libsofthsm2.so: mapped by 3 applications (openssl, pkcs11-tool, %s); ok\n' \
        "$PYEXE_RESOLVED" > "$vdir/inventory.txt"
}

self_test_units() {
    command -v pkill >/dev/null 2>&1 || { echo "self-test FAIL: pkill missing" >&2; return 1; }
    command -v pgrep >/dev/null 2>&1 || { echo "self-test FAIL: pgrep missing" >&2; return 1; }
    # Drive the production cleanup() wiring itself — one loop per loop
    # variable — so a mutant on any of its kill_loop lines fails here.
    # Production initializes these below the --self-test dispatch, so the
    # self-test sets its own (OUT stays empty: cleanup removes nothing).
    # Loops detach from our pipes: a stray must never hold a caller pipe.
    OUT= KEEP=0
    TOOLLOOP= SSLLOOP= PYPID=
    loop1= loop2= loop3= child1= child2= child3=
    n=1
    while [ "$n" -le 3 ]; do
        ( trap '' TERM; while :; do sleep 30; done ) \
            </dev/null >/dev/null 2>&1 &
        eval "loop$n=$!"
        n=$((n + 1))
    done
    sleep 0.3
    child1=$(pgrep -P "$loop1" | head -n 1)
    child2=$(pgrep -P "$loop2" | head -n 1)
    child3=$(pgrep -P "$loop3" | head -n 1)
    if [ -z "$child1" ] || [ -z "$child2" ] || [ -z "$child3" ]; then
        echo "self-test FAIL: no loop child" >&2
        kill -KILL "$loop1" "$loop2" "$loop3" 2>/dev/null || true
        return 1
    fi
    TOOLLOOP=$loop1
    SSLLOOP=$loop2
    PYPID=$loop3
    cleanup
    i=0
    while { kill -0 "$loop1" 2>/dev/null || kill -0 "$child1" 2>/dev/null \
        || kill -0 "$loop2" 2>/dev/null || kill -0 "$child2" 2>/dev/null \
        || kill -0 "$loop3" 2>/dev/null || kill -0 "$child3" 2>/dev/null; } \
        && [ "$i" -lt 6 ]; do
        sleep 0.5
        i=$((i + 1))
    done
    if kill -0 "$loop1" 2>/dev/null || kill -0 "$child1" 2>/dev/null \
        || kill -0 "$loop2" 2>/dev/null || kill -0 "$child2" 2>/dev/null \
        || kill -0 "$loop3" 2>/dev/null || kill -0 "$child3" 2>/dev/null; then
        echo "self-test FAIL: loop or child survived" >&2
        kill -KILL "$loop1" "$child1" "$loop2" "$child2" "$loop3" "$child3" \
            2>/dev/null || true
        return 1
    fi
    TOOLLOOP= SSLLOOP= PYPID=
    cleanup || { echo "self-test FAIL: empty cleanup" >&2; return 1; }
    kill_loop ""
    work=$(mktemp -d "${TMPDIR:-/tmp}/demo-selftest-XXXXXX") \
        || { echo "self-test FAIL: mktemp" >&2; return 1; }
    trap 'rm -rf "$work"' EXIT
    # Positive: each caller executable joins SoftHSM by an edge row
    # (python3.14 exercises the resolved-name reality).
    cat > "$work/good.json" <<'JSON'
{"modules": [{"id": "m0", "paths": ["/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"]}],
 "callers": [{"id": "c0", "image": {"exe": {"path": "/usr/bin/openssl"}}},
             {"id": "c1", "image": {"exe": {"path": "/usr/bin/pkcs11-tool"}}},
             {"id": "c2", "image": {"exe": {"path": "/usr/bin/python3.14"}}}],
 "edges": [{"caller": "c0", "module": "m0"},
           {"caller": "c1", "module": "m0"},
           {"caller": "c2", "module": "m0"}]}
JSON
    check_inventory_names "$work/good.json" openssl pkcs11-tool python3.14 \
        >/dev/null 2>&1 \
        || { echo "self-test FAIL: joined callers refused" >&2; return 1; }
    # Negative: the three names exist only outside the SoftHSM join —
    # callers of another module plus gap text — and SoftHSM is edgeless.
    cat > "$work/bad.json" <<'JSON'
{"modules": [{"id": "m0", "paths": ["/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"]},
             {"id": "m1", "paths": ["/usr/lib/other.so"]}],
 "callers": [{"id": "c0", "image": {"exe": {"path": "/usr/bin/openssl"}}},
             {"id": "c1", "image": {"exe": {"path": "/usr/bin/pkcs11-tool"}}},
             {"id": "c2", "image": {"exe": {"path": "/usr/bin/python3.14"}}}],
 "edges": [{"caller": "c0", "module": "m1"},
           {"caller": "c1", "module": "m1"},
           {"caller": "c2", "module": "m1"}],
 "gaps": [{"subject": "openssl pkcs11-tool python3 deferred", "reason": "x"}]}
JSON
    if check_inventory_names "$work/bad.json" openssl pkcs11-tool python3.14 \
        >/dev/null 2>&1; then
        echo "self-test FAIL: unjoined names accepted" >&2; return 1
    fi
    # Partial join and malformed inputs refuse just as loudly.
    cat > "$work/partial.json" <<'JSON'
{"modules": [{"id": "m0", "paths": ["/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"]}],
 "callers": [{"id": "c0", "image": {"exe": {"path": "/usr/bin/openssl"}}}],
 "edges": [{"caller": "c0", "module": "m0"}]}
JSON
    if check_inventory_names "$work/partial.json" openssl pkcs11-tool \
        >/dev/null 2>&1; then
        echo "self-test FAIL: partial join accepted" >&2; return 1
    fi
    echo "{not json" > "$work/broken.json"
    if check_inventory_names "$work/broken.json" openssl \
        >/dev/null 2>&1; then
        echo "self-test FAIL: malformed JSON accepted" >&2; return 1
    fi
    if check_inventory_names "$work/missing.json" openssl \
        >/dev/null 2>&1; then
        echo "self-test FAIL: missing JSON accepted" >&2; return 1
    fi
    cat > "$work/nomod.json" <<'JSON'
{"modules": [{"id": "m1", "paths": ["/usr/lib/other.so"]}],
 "callers": [{"id": "c0", "image": {"exe": {"path": "/usr/bin/openssl"}}}],
 "edges": [{"caller": "c0", "module": "m1"}]}
JSON
    if check_inventory_names "$work/nomod.json" openssl \
        >/dev/null 2>&1; then
        echo "self-test FAIL: missing SoftHSM module accepted" >&2; return 1
    fi
    # verify_inventory_names: the production tail with stub PATH tools.
    # Each case runs in a subshell (verify exits on failure); the green
    # case must pass and each single-unjoined-name case must refuse, so
    # dropping any name argument or short-circuiting the guard fails.
    stubbin=$work/stubbin; mkdir -p "$stubbin"
    printf '#!/bin/sh\nexit 0\n' > "$stubbin/pkcs11-tool"
    printf '#!/bin/sh\nexit 0\n' > "$stubbin/openssl"
    chmod +x "$stubbin/pkcs11-tool" "$stubbin/openssl"
    PATH_SAVED=$PATH; PATH="$stubbin:$PATH"; export PATH
    PYEXE_RESOLVED=$(basename "$(readlink -f "$(command -v python3)")")
    write_verify_case "$work/vgood" c0 c1 c2
    OUT=$work/vgood
    if ( verify_inventory_names ) >/dev/null 2>&1; then :; else
        echo "self-test FAIL: verify green refused" >&2; return 1
    fi
    for vmiss in c0 c1 c2; do
        vkeep=""
        for vid in c0 c1 c2; do
            [ "$vid" = "$vmiss" ] || vkeep="$vkeep $vid"
        done
        # shellcheck disable=SC2086
        write_verify_case "$work/vbad-$vmiss" $vkeep
        OUT=$work/vbad-$vmiss
        if ( verify_inventory_names ) >/dev/null 2>&1; then
            echo "self-test FAIL: verify accepted unjoined $vmiss" >&2
            return 1
        fi
    done
    PATH=$PATH_SAVED; export PATH
    OUT=
    rm -rf "$work"
    trap - EXIT
    echo "demo self-test: OK"
    return 0
}

while [ "$#" -gt 0 ]; do
    case $1 in
        --observer) [ "$#" -ge 2 ] || usage; OBSERVER=$2; shift 2 ;;
        --duration) [ "$#" -ge 2 ] || usage; DURATION=$2; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --help) usage ;;
        --self-test) shift; [ $# -eq 0 ] || usage; self_test_units; exit $? ;;
        *) usage ;;
    esac
done
case $DURATION in
    ''|*[!0-9]*|0*) echo "demo: --duration wants seconds, got '$DURATION'" >&2; exit 2 ;;
esac
[ "$DURATION" -le 600 ] || { echo "demo: --duration above 600s refused" >&2; exit 2; }

# Missing-tool checks first: one line each, before anything is built or run.
command -v softhsm2-util >/dev/null 2>&1 \
    || { echo "demo: softhsm2-util not found; install SoftHSM (softhsm2 / softhsm), then rerun this script" >&2; exit 2; }
command -v pkcs11-tool >/dev/null 2>&1 \
    || { echo "demo: pkcs11-tool not found; install OpenSC (opensc), then rerun this script" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 \
    || { echo "demo: python3 not found; install Python 3, then rerun this script" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 \
    || { echo "demo: openssl not found; install OpenSSL, then rerun this script" >&2; exit 2; }
probe() { for p in "$@"; do [ -e "$p" ] && { echo "$p"; return 0; }; done; return 1; }
SOFTHSM=$(probe /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so /usr/lib64/softhsm/libsofthsm2.so) \
    || { echo "demo: no SoftHSM library found; install SoftHSM (softhsm2 / softhsm), then rerun this script" >&2; exit 2; }
PKCS11SO=$(probe /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so /usr/lib64/ossl-modules/pkcs11.so) \
    || { echo "demo: no pkcs11-provider module found; install it (pkcs11-provider), then rerun this script" >&2; exit 2; }
case $OBSERVER in
    */*) [ -x "$OBSERVER" ] \
        || { echo "demo: p11scope not found; pass --observer PATH to the p11scope binary, then rerun this script" >&2; exit 2; } ;;
    *) command -v "$OBSERVER" >/dev/null 2>&1 \
        || { echo "demo: p11scope not found; pass --observer PATH to the p11scope binary, then rerun this script" >&2; exit 2; }
        # Resolve a bare name now: sudo does not share our PATH, so the
        # later sudo invocation must use the absolute path we verified.
        OBSERVER=$(command -v "$OBSERVER") ;;
esac
command -v pkill >/dev/null 2>&1 \
    || { echo "demo: pkill not found; install procps, then rerun this script" >&2; exit 2; }
sudo -n true >/dev/null 2>&1 \
    || { echo "demo: this demo needs passwordless sudo for the captures" >&2; exit 2; }
sudo -n "$OBSERVER" --version >/dev/null 2>&1 \
    || { echo "demo: cannot run $OBSERVER via passwordless sudo; pass --observer PATH to a sudo-runnable p11scope binary" >&2; exit 2; }

OUT=
PYPID=
TOOLLOOP=
SSLLOOP=
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

OUT=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-demo-XXXXXX")
[ "$KEEP" -eq 1 ] && echo "demo: output kept in $OUT" >&2
mkdir -p "$OUT/tokens"
export SOFTHSM2_CONF="$OUT/softhsm2.conf"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$OUT" \
    > "$SOFTHSM2_CONF"

echo "demo: making a SoftHSM token ..." >&2
softhsm2-util --init-token --free --label demo --so-pin 5678 --pin 1234 >/dev/null \
    || { echo "demo: token init failed" >&2; exit 1; }
pkcs11-tool --module "$SOFTHSM" --login --pin 1234 --keypairgen --key-type rsa:2048 \
    --id 01 --label demo-sign >/dev/null \
    || { echo "demo: keypairgen failed" >&2; exit 1; }
printf 'hello-demo' > "$OUT/data"

# openssl.cnf expands the two probed paths, so this heredoc is unquoted.
cat > "$OUT/openssl.cnf" <<EOF
HOME = .
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = $PKCS11SO
pkcs11-module-path = $SOFTHSM
pkcs11-module-token-pin = 1234
activate = 1
EOF

cat > "$OUT/signloop.py" <<'PYEOF'
"""SoftHSM RSA sign loop for the p11scope demo (ctypes, stdlib only)."""
import ctypes
import os
import sys
import time

CKU_USER = 1
CKF_SERIAL_SESSION = 4
CKF_RW_SESSION = 2
CKO_PRIVATE_KEY = 3
CKA_CLASS = 0x0
CKA_ID = 0x102
CKM_RSA_PKCS = 0x1


class CK_ATTRIBUTE(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_ulong),
        ("pValue", ctypes.c_void_p),
        ("ulValueLen", ctypes.c_ulong),
    ]


class CK_MECHANISM(ctypes.Structure):
    _fields_ = [
        ("mechanism", ctypes.c_ulong),
        ("pParameter", ctypes.c_void_p),
        ("ulParameterLen", ctypes.c_ulong),
    ]


def main():
    module, secs = sys.argv[1], int(sys.argv[2])
    lib = ctypes.CDLL(module)
    for name, args in [
        ("C_Initialize", [ctypes.c_void_p]),
        ("C_Finalize", [ctypes.c_void_p]),
        ("C_GetSlotList", [ctypes.c_ubyte, ctypes.c_void_p, ctypes.c_void_p]),
        ("C_OpenSession", [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]),
        ("C_CloseSession", [ctypes.c_ulong]),
        ("C_Login", [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong]),
        ("C_Logout", [ctypes.c_ulong]),
        ("C_FindObjectsInit", [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong]),
        ("C_FindObjects", [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]),
        ("C_FindObjectsFinal", [ctypes.c_ulong]),
        ("C_SignInit", [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong]),
        ("C_Sign", [ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_void_p]),
    ]:
        fn = getattr(lib, name)
        fn.argtypes = args
        fn.restype = ctypes.c_ulong
    if lib.C_Initialize(None):
        print("signloop: C_Initialize failed", file=sys.stderr)
        return 1
    nslots = ctypes.c_ulong(16)
    slots = (ctypes.c_ulong * 16)()
    if lib.C_GetSlotList(1, slots, ctypes.byref(nslots)) or not nslots.value:
        print("signloop: no token slot", file=sys.stderr)
        return 1
    session = ctypes.c_ulong(0)
    if lib.C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, None, None, ctypes.byref(session)):
        print("signloop: C_OpenSession failed", file=sys.stderr)
        return 1
    if lib.C_Login(session.value, CKU_USER, b"1234", 4):
        print("signloop: C_Login failed", file=sys.stderr)
        return 1
    klass = ctypes.c_ulong(CKO_PRIVATE_KEY)
    keyid = ctypes.c_ubyte(0x01)
    findt = (CK_ATTRIBUTE * 2)(
        CK_ATTRIBUTE(CKA_CLASS, ctypes.addressof(klass), ctypes.sizeof(klass)),
        CK_ATTRIBUTE(CKA_ID, ctypes.addressof(keyid), ctypes.sizeof(keyid)),
    )
    privkey = ctypes.c_ulong(0)
    nfound = ctypes.c_ulong(0)
    if (
        lib.C_FindObjectsInit(session.value, findt, 2)
        or lib.C_FindObjects(session.value, ctypes.byref(privkey), 1, ctypes.byref(nfound))
        or lib.C_FindObjectsFinal(session.value)
        or not nfound.value
    ):
        print("signloop: RSA key id 01 not found", file=sys.stderr)
        return 1
    print(f"READY pid={os.getpid()}", flush=True)
    prefix = bytes([0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20])
    data = prefix + bytes([0xA5]) * 32
    mech = CK_MECHANISM(CKM_RSA_PKCS, None, 0)
    sig = ctypes.create_string_buffer(512)
    siglen = ctypes.c_ulong(0)
    signs = errors = 0
    deadline = time.monotonic() + secs
    while time.monotonic() < deadline:
        siglen.value = 512
        rv = lib.C_SignInit(session.value, ctypes.byref(mech), privkey.value)
        if not rv:
            rv = lib.C_Sign(session.value, data, len(data), sig, ctypes.byref(siglen))
        if rv:
            errors += 1
        else:
            signs += 1
        time.sleep(0.1)
    print(f"SIGNLOOP {{\"pid\":{os.getpid()},\"signs\":{signs},\"errors\":{errors}}}", flush=True)
    lib.C_Logout(session.value)
    lib.C_CloseSession(session.value)
    lib.C_Finalize(None)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
PYEOF

echo "demo: starting the three callers ..." >&2
LOOP_SECS=$((DURATION + PROFILE_SECS + 60))
python3 -I "$OUT/signloop.py" "$SOFTHSM" "$LOOP_SECS" >"$OUT/py.log" 2>&1 &
PYPID=$!
# set +e in each loop: one failed sign must not stop the demo load; the
# per-iteration output stays in the loop log for diagnosis.
( set +e
  while :; do
    pkcs11-tool --module "$SOFTHSM" --login --pin 1234 --sign \
        --mechanism SHA256-RSA-PKCS --id 01 \
        --input-file "$OUT/data" --output-file "$OUT/sig-tool" >>"$OUT/tool.log" 2>&1
done ) &
TOOLLOOP=$!
( set +e
  while :; do
    OPENSSL_CONF="$OUT/openssl.cnf" openssl pkeyutl -sign \
        -inkey 'pkcs11:token=demo;object=demo-sign;type=private' \
        -in "$OUT/data" -out "$OUT/sig-ssl" >>"$OUT/ssl.log" 2>&1
done ) &
SSLLOOP=$!

# The python signer must be past setup (token + key + READY) before capture.
i=0
while [ "$i" -lt 30 ]; do
    if grep -q READY "$OUT/py.log" 2>/dev/null; then break; fi
    if ! kill -0 "$PYPID" 2>/dev/null; then
        echo "demo: the python signer died; its log follows" >&2
        cat "$OUT/py.log" >&2 || true
        exit 1
    fi
    sleep 2
    i=$((i + 1))
done
if ! grep -q READY "$OUT/py.log" 2>/dev/null; then
    echo "demo: the python signer never reported READY; its log follows" >&2
    cat "$OUT/py.log" >&2 || true
    exit 1
fi
sleep 2
if ! kill -0 "$PYPID" 2>/dev/null; then
    echo "demo: the python signer died; its log follows" >&2
    cat "$OUT/py.log" >&2 || true
    exit 1
fi

echo "demo: capturing $DURATION s of system inventory ..." >&2
status=0
sudo -n "$OBSERVER" inventory --system \
    --duration "${DURATION}s" -o "$OUT/inventory.json" >"$OUT/inventory.txt" 2>"$OUT/inventory.err" \
    || status=$?
cat "$OUT/inventory.txt"
if [ "$status" -ne 0 ]; then
    echo "demo: system inventory failed (exit $status); its stderr follows" >&2
    cat "$OUT/inventory.err" >&2 || true
    exit 1
fi

echo "demo: profiling the python caller (pid $PYPID) for $PROFILE_SECS s ..." >&2
status=0
sudo -n "$OBSERVER" profile --pid "$PYPID" \
    --duration "${PROFILE_SECS}s" -o "$OUT/profile.json" >"$OUT/profile.txt" 2>"$OUT/profile.err" \
    || status=$?
cat "$OUT/profile.txt"
if [ "$status" -ne 0 ]; then
    echo "demo: profile failed (exit $status); its stderr follows" >&2
    cat "$OUT/profile.err" >&2 || true
    exit 1
fi

# Production tail: the bare verify call IS the demo's verdict (its
# exit status is the script's). Pinned exactly by the names suite.
verify_inventory_names
