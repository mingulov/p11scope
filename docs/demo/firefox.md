<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# Demo: watch Firefox do cryptography

Goal: point p11scope at your already-running Firefox, browse normally,
and see the real cryptographic calls behind two page loads: key
exchange, signatures being checked, page encryption. No token, no
setup: Firefox always carries its own PKCS#11 module
(`libsoftokn3.so`), so there is always something to watch.

## What you need

- Firefox already running (yours, with your profile).
- Docker, as on the [demos front page](README.md). The `docker run`
  flags below are the same ones explained there.

## Steps

1. Find Firefox's main process id (the oldest `firefox` process):

   ```sh
   FFPID=$(pgrep firefox | sort -n | head -1)
   ps -p "$FFPID" -o pid,args
   ```

   If `pgrep` prints nothing, start Firefox first.

2. In a terminal, start watching that process for 60 seconds:

   ```sh
   docker run --rm --pid=host --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --cap-add LEASE -v /sys/fs/cgroup:/sys/fs/cgroup:ro --security-opt apparmor=unconfined ghcr.io/mingulov/p11scope:latest profile --pid "$FFPID" --duration 60s
   ```

   Wait until it says `capturing:` (a busy machine can take a minute).
   Only what happens after that line is counted.

   Alternative: `--cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add
   DAC_READ_SEARCH` in place of the `--cap-drop ALL` and five
   `--cap-add` flags.
   `CAP_SYS_ADMIN` grants very broad power — close to full root
   (mounts, namespaces, many kernel admin operations) — so use it
   only when needed. What it adds for p11scope is file learning
   (fanotify): it catches a short-lived process's first load of a new
   provider file; without it that case is a named gap in the report.
   On Docker older than 24, whose default seccomp allows `bpf()` only
   with `CAP_SYS_ADMIN`, it is also the way to run without the
   [seccomp file](../../deploy/seccomp-p11scope.json).

3. While it runs, open one or two sites you have not visited today (a
   news site, for example). Fresh sites make fresh cryptography;
   already-open pages mostly sit quiet.

4. Wait for the command to finish (it stops by itself), and read the
   report.

## What you will see

Real output, trimmed: desktop Firefox loading two fresh sites in the
window (your sites and counts will differ; the shape is the same).
`[...]` marks trimmed lines.

```
p11scope - PID scope - up 00:01:00 - mode profile - /snap/firefox/9057/usr/lib/firefox/libsoftokn3.so
caller: /snap/firefox/9057/usr/lib/firefox/firefox
22886 completed calls; 0 returned errors; 0 entries without an observed return.
coverage: partial - calls may be missing (function list not fully identified); names unconfirmed (21 unregistered mechanisms); call details degraded (62 session-tracking gaps)
[...]
C_DeriveKey                  libsoftokn3.so        294      0     8.2us    32.8us    65.5us         0
C_DecapsulateKey             libsoftokn3.so          7      0   524.3us     1.0ms     1.0ms         0
C_VerifyInit                 libsoftokn3.so         16      0     8.2us     1.0ms     1.0ms         0
C_Verify                     libsoftokn3.so         10      0   262.1us     1.0ms     1.0ms         0
C_EncryptMessage             libsoftokn3.so         51      0    16.4us    32.8us    65.5us         0
[...]
MECHANISM                       CALLS    ERR
CKM_HKDF_DERIVE                   244      0
CKM_AES_GCM                       129      0
CKM_ECDH1_DERIVE                    7      0
CKM_ML_KEM                          7      0
[...]
```

In plain words: `C_DeriveKey`/`CKM_HKDF_DERIVE` is the page
connection's key schedule, `C_Verify` is Firefox checking the site's
certificate signature, `C_EncryptMessage`/`CKM_AES_GCM` is the page
traffic being encrypted, and the `C_DecapsulateKey`/`CKM_ML_KEM` rows
mean at least one site negotiated post-quantum key exchange. The
`coverage: partial` line is normal on a busy machine: it names what
the observer could not prove, while your calls above it are counted
exactly.

If your site asks for a client certificate, logging in with it shows
signing rows (`C_Sign`) the same way.

## If you see something else

- `No completed calls observed`: nothing did cryptography in the
  window. Open a brand-new site (not a reload, not an already-open
  tab) while it says `capturing:` and try again.
- Almost nothing scanned, 0 providers: you dropped the
  `--security-opt apparmor=unconfined` flag on an AppArmor machine
  (Ubuntu), or you run Docker Desktop (it watches its virtual
  machine, not your PC).
- `doctor` refuses about BTF or the kernel: this PC cannot do live
  capture (needs `/sys/kernel/btf/vmlinux` and kernel 6.6+).
  See [Troubleshooting](../troubleshooting.md).

## What is not shown

p11scope never sees site names, page contents, passwords or keys —
only which cryptographic functions ran, how often and how long they
took. Calls from before the `capturing:` line are not counted, and a
site you already had open may reuse its connection and stay quiet.

Prefer a system package? Install v0.8.3 as on the [front
page](README.md), then run `sudo p11scope profile --pid "$FFPID"
--duration 60s` instead of the `docker run` line.

## Key operations: which keys, how big

The view above counts calls. To see the keys behind them — which
signatures were checked with which key sizes, and which key-exchange
keys Firefox created — run a system capture with key tracking:

```sh
docker run --rm --pid=host --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --cap-add LEASE -v /sys/fs/cgroup:/sys/fs/cgroup:ro --security-opt apparmor=unconfined ghcr.io/mingulov/p11scope:latest inventory --system --key-operations --key-sizes --duration 5m -v
```

No `--module`, no `/boot` mount: v0.7.3 starts key tracking over an
already-running Firefox by itself, reading the host kernel config
through the container. Key tracking needs about 8 stable scans
before it starts — a few minutes on a busy machine — so use 5
minutes or more (2 s a scan when idle, 10-15 s on a busy desktop).
While it seats, its progress goes to stderr, or the dashboard when it is open:

```
p11scope: key tracking: waiting for stable scans 3/8 (providers changing: +0 -0)
```

then, when tracking starts:

```
p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded)
```

Only what happens after that line gets per-key rows. While it runs,
open a few sites you have not visited today (the measurement below
drove 10 TLS sites across 9 minutes). To keep the report, add the
mount and owner flags from [Saving a
report](README.md#saving-a-report).

Real output, trimmed (`[...]` marks trimmed lines; your sites and
counts will differ), recorded with a pre-release build of the 0.7.3
fix (c1c9792a3):

```
key operations: 6712 keys on 1 provider; rev 19 partial; 2067 sessions
  /snap/firefox/9057/usr/lib/firefox/libsoftokn3.so: decapsulate 84 completed, 0 returned errors, 0 active operations (probably ML-KEM-768: 84) (i0, i56)
[...]
  /snap/firefox/9057/usr/lib/firefox/libsoftokn3.so: verify 33 completed, 0 returned errors, 0 active operations (probably RSA 2048: 24; probably EC 256-bit class: 8; probably RSA 4096: 1) (i0, i56)
[...]
  unknown keys: generate_key_pair 624 completed, [...]
  unknown key row generate_key_pair/not_applicable: CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN terminals=416, CKM_NSS_ML_KEM_KEY_PAIR_GEN terminals=208
```

In plain words: the `verify` line is Firefox checking site
certificates — 24 RSA (2048-bit keys), 8 ECDSA checks with probably
256-bit-class keys, 1 RSA 4096. The `generate_key_pair` lines are Firefox
making fresh per-connection TLS key-exchange keys: 624 pair calls
in all, 416 classical (ECDH) plus 208 post-quantum ML-KEM. Of
those 624 calls, 96 became tracked objects in the saved JSON: 48
public halves carrying creation evidence — 16 labeled `ec_p256`,
16 labeled `x25519`, 16 carrying only the raw numeric
creation-template code `parameter_set: 2` with no combined object
label. That code alone names no family: the schema reads it only
beside an established key_type (code 2 spans ML-DSA-65,
ML-KEM-768 and SLH-DSA sets; `ml_kem_768` needs key_type
CKK_ML_KEM beside it), and key_type here is unestablished. The
other 48 are fully unlabeled private halves, each sharing its
partner's birth interval. The `decapsulate 84 (probably
ML-KEM-768: 84)` line is a separate operation-row fact about
ML-KEM use: no key-operation row in this run references a created
object, so it must not be read as 84 of the generated pairs being
used, and v0.7.3 claims no linkage from creation labels to later
use rows. Counts vary by site and duration; the shape — verifies
sized by curve and modulus, generated pairs split by mechanism —
is the same.
