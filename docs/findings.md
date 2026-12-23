<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# What p11scope shows in real programs

Real cases found by watching unmodified programs. Each one is a question you
can ask about your own programs, with the command that answers it.

- [Does the program use an algorithm I did not expect?](#an-old-algorithm-nobody-asked-for-firefox)
- [Did the approved operation really happen?](#the-approved-operation-that-never-happened-a-tool-in-fips-mode)
- [Does a provider do more than it was asked to?](#a-call-the-program-never-made-opensc)
- [Do my programs keep to our crypto policy?](#check-your-own-programs-against-a-policy)

## An old algorithm nobody asked for: Firefox

**Question:** which cryptography does my browser really use?

```sh
sudo p11scope inventory --system --key-operations --key-sizes \
  --provider-info --duration 5m
```

Browse a few HTTPS sites while it runs. Firefox 158 showed modern
cryptography, ML-KEM included, and also something unexpected: `C_WrapKey` with
`CKM_DES3_ECB`. NSS, the library Firefox uses, was encrypting TLS session
secrets with **Triple DES**, although the same provider supports AES.

The connection details in the browser do not show this. The source code confirms
it: when NSS picks a mechanism for this job, Triple DES is
first in its list and AES comes later.

- Reported as [Mozilla bug 2102042](https://bugzilla.mozilla.org/show_bug.cgi?id=2102042),
  *NSS prefers Triple DES over AES for TLS session secret wrapping* (not yet confirmed
  by Mozilla in December 2026).
- The report claims no practical attack. The point is the default use of an old
  algorithm where a modern one is available.
- To try it yourself, follow the [Firefox demo](demo/firefox.md).

**What to look for:** a mechanism in the table that your policy does not allow,
or that you cannot explain.

## The approved operation that never happened: a tool in FIPS mode

**Question:** the system runs in FIPS mode and the command succeeded. Was an
approved operation really used?

```sh
sudo p11scope run --trace -- TOOL ARGS...
```

One command-line tool, on a system installed in FIPS mode, encrypts a message
without a warning and exits with 0. The trace shows what it really did:

- The message itself was encrypted with AES. That is fine.
- The message key was sent with `C_WrapKey` and `CKM_RSA_PKCS`, the old RSA
  PKCS#1 v1.5 method. The provider does not list it as approved, but it returned
  `CKR_OK` all the same.
- **No approved operation for that step appears anywhere in the trace**, and the
  tool said nothing about it.

The same tool also gave a good example of the opposite. Asked for a signature
with SHA-1, it refused, and the trace shows no `C_SignInit` at all: the request
was stopped before it reached the provider.

**What to look for:** the operation you expect, and whether it is missing. "FIPS
mode is on" and "it worked" do not say which operation was used.

## A call the program never made: OpenSC

**Question:** does the provider do only what the program asked for?

```sh
sudo p11scope run --count-internal-calls -- \
  pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so -I
```

With OpenSC 0.27.0-rc1 (columns shortened):

```text
5 completed calls; 0 returned errors; 0 entries without an observed return.
1 internal call counted separately (never in totals).
FUNCTION                     PROVIDER            CALLS    ERR  INTERNAL
C_Finalize                   opensc-pkcs11.so        1      0         1
C_GetInfo                    opensc-pkcs11.so        1      0         0
C_GetInterface               opensc-pkcs11.so        1      0         0
C_GetSlotList                opensc-pkcs11.so        1      0         0
C_Initialize [init: ok]      opensc-pkcs11.so        1      0         0
```

`pkcs11-tool` called `C_Finalize` once, at its end. The provider ran it
**twice**: OpenSC calls its own `C_Finalize` from inside `C_Initialize`, to
clean up before it starts. Nothing had been started yet, so that inner call
returns `CKR_CRYPTOKI_NOT_INITIALIZED`. It is harmless.

It matters when you count or compare:

- A plain function tracer shows two `C_Finalize` calls, one of them failed. That
  looks like a bug in the program, but the program did nothing wrong.
- p11scope counts what the program asked for, and names the rest apart. Without
  `--count-internal-calls` you see one line: *1 internal call excluded from
  totals*.

**What to look for:** a number in the `INTERNAL` column when a function seems to
be called more often than your program calls it.

## Check your own programs against a policy

**Question:** do the programs on this machine keep to FIPS rules, to a company
policy, or to a plan for post-quantum cryptography?

Settings and certificates say what *should* be used. p11scope shows which
operations your programs *really* ran through PKCS#11, by program, mechanism and
key size:

```sh
# 1. Record the whole machine while the programs do their normal work.
sudo p11scope inventory --system --key-operations --key-sizes \
  --duration 5m -o before.json
# 2. A list of the cryptography in use, in CycloneDX 1.6 format, for other tools.
p11scope inventory cbom before.json -o crypto.cdx.json
# 3. After an update: record again as after.json. Which programs and provider
#    files are different?
p11scope inventory diff before.json after.json
```

Step 3 does not compare mechanisms. For those, put the lists from step 2 side by
side.

Then compare the mechanisms with your own list: is there one that is not allowed,
such as Triple DES, SHA-1 signatures or short RSA keys? Is an operation missing
that your policy requires?

p11scope gives you evidence, not a verdict. It does not know your policy, it sees
only what ran while it was watching, and only calls through PKCS#11. It does not
replace a certification or an audit.

## Read the coverage line first

An operation that is missing from a report proves something only if the report
saw everything. When the coverage line says `partial`, calls may be missing, and
the reason is named there. See
[the evidence model](usage.md#the-evidencecompleteness-model).
