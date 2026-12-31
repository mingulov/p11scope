<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# Using p11scope

This is the operator's guide: what the tool does, what it refuses to do,
how to run it, and what its output actually proves. Measured examples below
name the script that produced them so they can be reproduced; fixed
implementation limits are code contracts, not measurements.

New to p11scope? Start here:

- [Quickstart](#quickstart) — a throwaway SoftHSM token and your first observed workload, in a few minutes.
- [Install](install.md#install) — release bundles, system packages, and building from source.
- [Troubleshooting](troubleshooting.md) — what a refusal or an empty capture means, and the fix.
- [Known limitations](known-limitations.md) — what this release does not do, before relying on a capture.

> **Status: v0.8.3.** This source provides `doctor`,
> `inspect`, `profile` (including `--mode metrics`),
> `trace`, `run` and `inventory` (with PID, cgroup and system scopes, offline `diff`
> comparison and diagnostics, streaming `--event-log -` output, and opt-in live key
> operations with inferred families, opt-in sizes and creation-template curves), with
> memory-scan discovery,
> `C_GetInterface`, multi-module capture, owned-child live discovery,
> per-edge entry counts, FULL object-attribute capture in release builds
> (P0 stays an explicit option), repeatable `--exclude-module`, and schema v3; its
> [known limitations](../CHANGELOG.md#known-limitations) apply throughout,
> [Install](install.md#install) describes the release bundles and
> building from source, and
> [CHANGELOG.md](../CHANGELOG.md#qualification-of-this-release) records what
> this release was qualified on. The [privacy boundary](#what-it-does-not-intentionally-decode)
> combines unchanged allowlists v1/v2 with the approved FULL sections of v3; the
> [profile schema](schema/observed-profile-v3.md) defines public profile evidence.

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made.

`--counter-mode counts|timestamps|latency` selects kernel aggregation for `profile`
with `--mode metrics` and for `run` with `--mode metrics` on eligible LP64 hosts,
subject to mode-specific load and memory limits. Latency banks grow with the host possible-CPU count
and refuse with `counter-memory-limit` past the per-capture kernel-map
memory cap on hosts with many CPUs. Omit `--counter-mode` to keep
existing metrics behavior. `--select-endpoint <FUNCTION>` beside
`--mode metrics` with `--counter-mode` names one endpoint for full
detail while aggregate counters continue; the name must resolve to
exactly one broad slot, otherwise the selection refuses by name and
the capture continues aggregate-only. The detail is the function's
own broad-counter cells between selection and close; if the watched
process replaces itself (exec) in between, the detail is withheld
with a named reason while aggregate counts continue. The attempt is
recorded in the report's additive `selected_detail` ledger; aggregate
and detail counts are never summed.

- [What it does](#what-it-does)
- [What it does NOT intentionally decode](#what-it-does-not-intentionally-decode)
- [Installing system packages](#installing-system-packages)
- [Quickstart](#quickstart)
- [Inventory diagnostics](#inventory-diagnostics)
- [Offline inventory comparison](#offline-inventory-comparison)
- [PKCS #11 versions and interface names](#pkcs-11-versions-and-interface-names)
- [Privileges, per environment](#privileges-per-environment)
- [PID namespaces](#pid-namespaces)
- [Live host capability and unsupported environments](#live-host-capability-and-unsupported-environments)
- [Overhead (measured)](#overhead-measured)
- [The evidence/completeness model](#the-evidencecompleteness-model)
- [Honest claims](#honest-claims)
- [Related docs](#related-docs)

## What it does

`p11scope` attaches eBPF uprobes to a running process's (or a whole
cgroup's) PKCS#11 provider `.so`, at offsets discovered from the
provider's own function table — no source changes, no config changes, no
replacing the module with a shim. It aggregates function/mechanism/error/
latency counts (`profile`/`metrics` modes) or streams one line per call
for a bounded investigation window (`trace` mode), and writes a versioned
`observed-profile.json` for migration assessment
(`docs/schema/observed-profile-v3.md`) or an operator to read directly.

## What it does NOT intentionally decode

There is no decoder or dump flag for PINs, key material, `CKA_VALUE`, labels,
`CKA_ID`, plaintext, ciphertext, signatures, wrapped blobs, random output,
operation-state blobs, raw mechanism byte arrays, raw session handles, or
ordinary buffers.

Public profile evidence covers functions, mechanisms, return
codes, latency and admitted lifecycle observations. Key creation, derivation
and destruction are shown the same way: calls such as `C_CreateObject`,
`C_GenerateKey`, `C_GenerateKeyPair`, `C_DeriveKey`, `C_UnwrapKey`,
`C_CopyObject` and `C_DestroyObject` appear as function rows with their
mechanism id and call count; parameters and key material
are never decoded. Every observed mechanism id is shown with its
call/error counts: standard ids and 53 listed vendor ids (NSS,
CloudHSM, YubiHSM, Luna) keep their `CKM_*` names as a display-only
layer, other ids at or above `CKM_VENDOR_DEFINED` (`0x80000000`)
show as `vendor-defined 0x…` with the exact number, and other
unknown ids show as `unknown 0x…`. Every vendor's ids publish the
same way, by number with counts; removing the name table would
change only the displayed name, never counts or publication. Ids
outside the registry are marked unregistered (`registered: false` in
JSON) instead of only a total. Ids above `0xFFFFFFFF` count in the
total only. The per-id table holds 256 distinct ids per capture;
further observations shed into the named
`evidence.mechanism_id_overflow` count and force `PARTIAL`, never
silently. Profile, trace
and metrics publish no object handles
or object attribute facts. `evidence.object_capture`
reports build availability, not an observed attribute. The unsafe diagnostic
build described below does not enlarge the default allowlist.

The default capture policy is `allowlisted`. For function metadata,
pointer-derived bytes reach output only by exact membership in a
finite published set — one of the 104 published function names. Other
values in that field are dropped even when
a caller aliases a metadata pointer into unrelated readable memory.
Mechanism ids are public constants: registered ids resolve by registry
membership, and unregistered ids publish as numeric id plus counts
only, never decoded into parameters. Ids above `0xFFFFFFFF` count in
the total only. `metrics`
mode uses `aggregate-only`, which reads no call arguments in the kernel at all.

Release builds default to FULL. For attested object calls under `allowlisted`,
FULL performs the approved bounded reads of `CKA_CLASS`, `CKA_KEY_TYPE`,
`CKA_TOKEN`, `CKA_VALUE_LEN`, `CKA_MODULUS_BITS` and finite `CKA_EC_PARAMS`
values, behind descriptor, ABI, span and result checks. These reads stay enabled
in `profile`, `trace` and `run` with `--manifest`, although those commands
publish no object facts. The explicit P0 build option
(`--no-default-features --features stub-object-attributes`) skips these six
attribute-value reads; it retains the separately approved handle and lifecycle
reads. FULL availability is not a claim that public object delivery is enabled.

The older unvalidated fixed-offset decoders still exist as a diagnostic, but
only in a build compiled with the off-by-default `unsafe-unvalidated-metadata`
Cargo feature *and* run with `--unsafe-unvalidated-metadata`. The flag alone
cannot enable code absent from the shipped eBPF object, `metrics` refuses the
flag, and the observer prints a warning naming the exposure when it is active.
The official builder selects `--no-default-features --features
stub-object-attributes` for P0, and packaging fails if the unsafe path is
reachable. See
[docs/privacy/allowlist-v1.md](privacy/allowlist-v1.md) with its
[v2 extension](privacy/allowlist-v2.md) and the explicitly approved
[v3 H7-E4 sections](privacy/allowlist-v3.md#h7-e4-attribute-capture-2026-10-20)
for the field-by-field enforcement (what is captured, why, and how each read
is gated — structural where a leak is impossible by construction, runtime-gated
where a length/null check stands in front of the read, each gate named with
the test that exercises it). The canary matrix includes secret, unterminated,
and hostile-alias `C_GetInterface` names and scans every artifact and observer-owned map
for their bytes. The [v3 header](privacy/allowlist-v3.md) identifies the approved
read, finite-vocabulary, result and retention rules and separately reviewed
presentation/caller metadata sections. Its remaining proposals grant no
capture authority or public object projection.

A profile is evidence of what the application *did* during the capture
window. It is never proof of what the application *cannot* do — see
[Honest claims](#honest-claims).

## Installing system packages

The v0.8.3 release provides `p11scope_0.8.3_amd64.deb` (Debian/Ubuntu) and
`p11scope-0.8.3-1.x86_64.rpm` (Fedora/RHEL) alongside the tarballs. The 0.8.3
packages appear under the release tag. Each
installs the same static observer plus the glibc discovery helper to
`/usr/bin`, with licenses and provenance under `/usr/share/doc/p11scope`,
and carries no file capabilities, set-id bits, services or maintainer
scripts. Installs are tested on Ubuntu 26.04 (DEB) and Fedora 44 (RPM).
The bundled helper needs glibc 2.34 or newer, so it does not run on older
distributions. Every release file carries a GitHub build-provenance attestation;
[Install](install.md#install) has the full bundle table. Download the
package and `SHA256SUMS`, verify both, then install the file:

```sh
download_dir=$(mktemp -d /var/tmp/p11scope-install.XXXXXX)
cd "$download_dir"
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/p11scope_0.8.3_amd64.deb
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify p11scope_0.8.3_amd64.deb --repo mingulov/p11scope
sudo apt install ./p11scope_0.8.3_amd64.deb
p11scope --version
sudo p11scope doctor
```

On Fedora/RHEL, download `p11scope-0.8.3-1.x86_64.rpm` instead, verify it
with `gh attestation verify p11scope-0.8.3-1.x86_64.rpm --repo mingulov/p11scope`,
and install with `sudo dnf install ./p11scope-0.8.3-1.x86_64.rpm`.

## PKCS #11 versions and interface names

Version values are reported metadata, not proof of a table's allocated extent
or a provider acceptance gate. An observed `C_GetFunctionList` return is bounded
to the known 68 legacy entries, including a table labelled 3.2. Interface
acquisition can retain available known extensions, up to 104 entries, when
supported by its source and bounded reads. A longer allocation alone does not
justify naming extra words as newer API fields.

Short or sparse acquired tables retain their usable targets and actual
ordinals, including around NULL or unusable entries. An acquired all-NULL table
is a valid empty observation. Unread words remain unavailable, never invented
NULLs. Actual missing or unusable portions of an established extent are
disclosed as incomplete coverage; a complete bounded legacy table is not
incomplete solely because its version label suggests a larger interface.

The standard name `"PKCS 11"` is common but not universal. Alternate, null,
unreadable and non-UTF-8 names do not by themselves discard observed targets.
Standard API names require layout evidence from a typed getter, an exact-standard
interface, an accepted manifest or exact agreement with the provider's own
exports. Other valid targets stay unknown and count-only; arbitrary memory is
not established as an API table by its size or header alone. Naming does not
grant mechanism, object or interface-selection semantics.

The observer and `p11scope inspect` make zero PKCS #11 calls. The explicit
offline `p11scope-discover` helper calls the available getter and enumeration
exports and makes ten bounded `C_GetInterface` compatibility calls when that
export is available (the fixed selector/version/flag matrix). These calls are
separate from live target observation; the helper never calls `C_Initialize`.

Interface-name discovery reads at most 64 bytes and never crosses the readable
VMA containing the pointer. A name without an in-VMA NUL is unreadable. Text
`inspect` escapes valid names; profile, metrics, and trace publish only bounded
classification consequences, never the name bytes.

## Quickstart

Start here (a few minutes). First give yourself a token to observe.
Install SoftHSM and `pkcs11-tool` if they are missing (`sudo apt install
softhsm2 opensc` on Debian/Ubuntu, `sudo dnf install softhsm opensc` on
Fedora/RHEL), then create a throwaway token and pick the module path for
this host:

```bash
demo_dir=$(mktemp -d /var/tmp/softhsm-demo.XXXXXX)
export SOFTHSM2_CONF="$demo_dir/softhsm2.conf"
mkdir -p "$demo_dir/tokens"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "$demo_dir" > "$SOFTHSM2_CONF"
softhsm2-util --init-token --slot 0 --label demo --so-pin 1234 --pin 1234
MODULE=/usr/lib64/pkcs11/libsofthsm2.so
[ -f "$MODULE" ] || MODULE=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
pkcs11-tool --module "$MODULE" -L
sudo --preserve-env=SOFTHSM2_CONF p11scope run --pause auto -- \
  pkcs11-tool --module "$MODULE" -L
```

(The `1234` values are throwaway PINs for this demo token; SoftHSM needs
at least 4 characters. The config and tokens live in a fresh directory
under `/var/tmp`, so your own SoftHSM setup is untouched; remove that
directory when you are done, then `unset SOFTHSM2_CONF`. `sudo` resets
the environment first, hence
`--preserve-env=SOFTHSM2_CONF` so the observed command sees the token.)

The 4-step command reference follows; read the concepts after it as needed
(`<PID>` below is a placeholder — use a PID from `inventory`, or `pidof <name>`):

```bash
# 1. What can this host do, and what does the target map? (sudo: reading
#    another user's process, and the BPF preflight, need the capture's privileges)
sudo p11scope doctor --pid <PID>
sudo p11scope inspect --pid <PID>

# 2. Count-only diagnostics — no helper or observer-initiated provider calls.
sudo p11scope profile --pid <PID> --duration 60 -o observed-profile.json

# 3. Or stream one line per call.
sudo p11scope trace --cgroup /sys/fs/cgroup/... --duration 15

# 3b. Or capture the whole machine with no PID or cgroup path.
sudo p11scope profile --system --duration 60 -o system-profile.json

# 4. Or start capture before releasing a command that loads the provider.
sudo p11scope run --module /opt/vendor/lib/pkcs11.so \
  -o observed-profile.json --pause auto -- /opt/application/bin/workload
```

Start with `inspect`: it shows every provider-shaped module the target maps.
An optional `--module` only narrows that set. On the measured p11-kit stack,
the one-shot `inspect` verdict leaves p11-kit's closure array unattached by
design — only its published tables would attach, and none of the lookalike
tables is published yet — while the later-fitting SoftHSM2 backend attaches;
the report is explicitly `PARTIAL`, not a claim that the proxy layer was
captured. A live Detailed capture admits a forwarding layer (such as the
p11-kit proxy) only through its published tables — publication evidence (a
live `C_GetFunctionList` / `C_GetInterface(List)` return, interface linkage,
a manifest, or export agreement) — in every scope and arrival order.
Unpublished templates take no slots, so the layer can never crowd out a real
provider; a layer with nothing published yet stays a named gap while the
capture continues. The gap line says what has no hooks and is therefore not
counted; each provider below counts the calls it receives (see
[Totals with more than one provider](#totals-with-more-than-one-provider)).
Under inventory, counter and broad admission a closure array that does not
fit whole is refused whole with its demand stated. The terminal report names
each refused or partially covered module with its reason: with `-v`, `run`
and `profile`
print a `Module gaps` section with the first five and an "and K more" line,
and `inventory` prints the admission reason under each refused module. A
capture whose only mapped provider is the forwarding layer (a process that
has not loaded the providers below it yet) starts with the layer named as
a `PARTIAL` gap — nothing of it is published yet — and attaches each
provider below it whole as the process loads it. Naming the layer with
`--module` narrows discovery to the named modules, so a provider below it
is captured only when also named; an operator-named layer keeps a
reserve-capped leading-templates prefix instead of published-only
admission, because a remote client's tables are handed out before any
export probe can observe the return.

#### Totals with more than one provider

Every provider counts its own calls. A proxy or a wrapper (the p11-kit proxy,
a remote client module, OpenSC `pkcs11-spy`) is a provider like any other: it
keeps all its calls, and a total is the sum over all providers. When more than
one provider has calls, a sentence beside the total says that a call which is
passed on from one provider to another counts at each of them, so the total can
be more than the calls the programs made. For a program that calls p11-kit,
which calls SoftHSM, each passed-on call is counted at both. `inventory` does
the same with entries (`Entries at all providers: N.`); its entries also hold
the calls a provider makes inside itself. Key operations are counted at each
provider too. The mechanism, session and login counts and the per-cgroup rows
are sums over every provider as well.

p11scope does not record who made a call. A later version will show it. In
JSON, `layer_totals.logical` is every call at every provider (the sum of
`functions[].calls`) and `layer_totals.made_by_recorded` is false. `inventory` writes all entries as `logical_entries`.

A wrapper such as `pkcs11-spy` often builds its function table at run time.
`run` counts its calls when the started program itself loads it, apart from the
cases in [KI-01](known-limitations.md#ki-01). In the other modes, without a
manifest or pre-arm, it can be attached late or never, and its calls then
appear only at the provider behind it ([KI-02](known-limitations.md#ki-02)).

The commands above begin with **passive diagnostics**. A scanned table
whose standard layout the scan itself proves — an exact `"PKCS 11"`
interface record naming the table, or a typed
getter export (`C_GetFunctionList`/`C_GetInterface`) with exact agreement
between the provider's own `.dynsym` and every retained non-NULL target
over a version-matched table — needs no manifest: its function slots
carry semantics and the MECHANISM table attributes registered `CKM_*`
mechanism ids by default (profile text notes
`mechanism names from the standard table (layout evidence: …)`; JSON rows
carry `attribution_basis: "standard_layout"`). A mechanism value outside
the registered `CKM_*` registry read through such a slot is counted only
(`mechanism value not in the registry (names unconfirmed): N`), never
published as a number. Tables without that layout proof stay count-only
without an accepted manifest: use their aggregate counts, return values
and latency. A `C_GetFunctionList`/`C_GetInterface`/`C_GetInterfaceList`
slot forwarded into another provider's object by ordinary linker
interposition (as under p11-kit-proxy) keeps the proof when that object's
own `.dynsym` defines the same name at that exact offset; the forwarded
slot itself stays count-only. Standard names require a typed legacy return, an
exact `"PKCS 11"` interface, an accepted manifest, or exact agreement between
the provider's own `.dynsym` and every retained non-NULL target
(`discovery[].tables[].linkage: "exports"`). `inspect` reports each table's
decoder walk in words — a fully walked table reads "fully walked", a
known-prefix table reads "known functions (newer functions unknown)" — while
JSON keeps the raw `walk` (`full`/`known_prefix`) and `version`. Without name
evidence, rows read
`function #<ordinal> (unnamed)` in the live table and trace
(`functions[].ordinals` and `functions[].target` in JSON), never a guessed
name. Missing mechanism or
session evidence does not mean the application used none. For those
semantics, use the separate
[attested capture workflow](#attested-semantic-capture).

### Text output: concise by default, `-v` for detail

Terminal text is short by default: the main results (providers, callers,
functions and mechanisms, key-operation rows), one coverage status line
(`coverage: complete since the probes attached`, or `coverage: partial` with
plain-word reasons — including `coverage: partial - counts complete since
probes attached; ...` when only names are unconfirmed; `inventory` reads
`coverage: complete`). When the counting ended at least a second before the
report, and always with `-v`, the same line ends with up to when the capture
counted (`; counted up to 116.9 s after the probes attached`, or `into the
run` under `inventory`), and a
`run with -v for details` hint. `-v` / `--verbose` shows the full detail —
every gap and limitation with reasons, evidence, per-slot or per-table data,
timing — plus the informational stderr notes. `--quiet` prints only the
summary head, for scripts. Complete output at every verbosity: `--json` on
inspect/inventory (incl. inventory diff, cbom); `-o FILE` on
profile/run/inventory; trace streams text to `-o FILE` or `-o -` (and run
--trace); inventory streams `--event-log`; doctor is text-only. Gap names in
default text are plain words; the machine names stay
in JSON, and in `-v` beside the plain words. `trace` streams one line per
event at every level and ends with the same totals and coverage lines plus,
when calls failed, a per-caller error-reason roll-up (below);
`-v` pairs machine names beside the plain reasons and adds its stderr notes.

A pid-scope capture names its target on stderr beside the readiness
line — `p11scope: target: pid <N> exe <path>`, or
`p11scope: target: pid <N> caller unknown: <reason>` when the exe link
could not be read — names the caller program on profile stdout after
the header (`caller: <path>`, or `caller unknown: <reason>`), and
carries the same identity in `capture.caller`
of the JSON report (`{exe, exe_unknown_reason}`, exactly one set).
When the target execs mid-capture — proven only when the executable
file identity (device + inode of the exe) changed between the
attach-time and end-of-capture reads — `exe` keeps the attach-time
program, `exec_to_exe` names the end-of-capture program, and a stderr
end note plus the stdout `caller:` line name both programs
(`(exec'd to <end-exe> during the capture)`). A rename or unlink of
the running executable is not an exec: the attach-time name stays with
no transition claimed. Per-program call counts are not attributed.
The report carries no PID number; the pid is an operator diagnostic
only. Cgroup and system scopes name no single caller.

Default stderr keeps the readiness line (`p11scope: capturing:`, which says
what the capture waits for while nothing is attached) and real warnings:
errors, actionable warnings, the owned child's nonzero status
(`command exited with status N`), and the outcome signals scripts match
(lane activation, the first pass headline, `capture ended:`, the
semantic-lane seal, the stop and cleanup-completed summaries, and the
inventory line saying the run deadline passed while a pass was still
collecting). Progress
detail — per-second cleanup progress, the detach estimate, per-pass lines
after the first, per-PID chatter, loader readiness, clean long-run
reports, the `p11scope: discovery:` completion summary, per-module
repeats — prints under `-v` or with `P11SCOPE_CAPTURE_DIAGNOSTICS=1`.
On `--system` and `--cgroup` captures the observer does not own, initial
loader arming finishes after the `capturing:` line. The report carries
that window as a counted gap only when the post-ready completion added
counting coverage — a new plan slot — because calls reaching that slot
before it attached were not counted; a completion that added no slot
files no gap, even one that attached dynamic export hooks (those hooks
detect provider publication, they count no calls). A `--pid`
capture finishes initial arming, and any `--select-endpoint` detail
window, before the `capturing:` line, so it has no such window.
`run` on a terminal never clears the screen: the final frame prints once
after the command exits.

Trace rows show an executable label when p11scope can establish which process
image made that call. For a command the observer owns, rows the identity
proof cannot resolve are labeled with the spawned command instead; anything
else still says `Unknown executable` and retains the PID/TID. The label
comes from the observed executable path: an interpreter may therefore appear
as `python` or `sh`, rather than the script or service name. Event times are
UTC. For cgroup traces, naming needs calls on both sides of a validated
executable sample. Early calls and short-lived or infrequent callers can stay
unknown; their count and admission rules are unchanged. Calls on functions
p11scope could not verify show names without decoded parameters; the trace
header says so once instead of marking every row. Previously printed rows
are not renamed later. See the [trace privacy contract](privacy/allowlist-v3.md#trace-executable-labels-p5u-2026-10-09)
for the sampling and retention limits. Installed cgroup naming checks for v0.4
are still in progress.

When traced calls fail, the trace tail says why per caller: a `CALLER ERROR
REASONS:` section after the coverage line lists each failing caller-and-function
pair with its return codes by name and count (`"firefox" (PID 1234)
exe="/usr/bin/firefox": C_Login: CKR_PIN_INCORRECT x3`). Concise output keeps
the top three reasons per row with an `and N more` tail; `-v` lists every
distinct code. Rows name callers exactly as the trace lines do (verified or
owned labels, otherwise `Unknown executable` with the PID); a code without a
name is shown as its number (`0x80000001`), as in the lines themselves. The roll-up counts rendered lines only:
a truncated trace says so, and counted errors with no failure reasons among
the rendered lines name that gap instead of printing an empty section.

> **`run` safety boundary:** `sudo p11scope run` requires valid non-root
> `SUDO_UID` and `SUDO_GID` values naming one existing non-root account and
> drops the child to that identity before releasing its private barrier. Root
> without that explicit target (or --user) and set-id invocations are refused.
> These environment values select the target account but do not authenticate that
> the launcher was `sudo`. The child has no capabilities, cannot gain
> privilege across exec, inherits the observer's environment unchanged (so
> the workload behaves as without p11scope), and does not inherit unrelated
> file descriptors. Note sudo itself resets the environment first: pass
> application variables with `sudo --preserve-env=NAME` or as
> `env NAME=value ...` after the `--`. Conversely, anything exported in a
> root shell (`sudo -i`/`-s`) now reaches the unprivileged child. Only
> p11scope's own control inputs are withheld from the child by name, with
> one stderr line under -v naming them: `SUDO_*` (the whole sudo namespace:
> the target-account selection plus anything else describing the sudo
> invocation a bare execution has none of) and `P11SCOPE_*` (p11scope's
> own control namespace). Apart from PATH, used to find CMD, values of
> inherited variables are never inspected or logged. The
> command is an opened ELF executable or `#!` script, opened by the observer
> (root under sudo) before any drop. An ELF runs by descriptor; a script runs
> by its path so the kernel resolves its `#!` exactly as a direct launch
> would, after the child re-verifies the path still names the opened file.
> Owned launch requires procfs mounted at `/proc`. An ELF executable is
> invoked through `/proc/self/fd`, so the target account needs no directory
> search permission on its path and a later path replacement cannot change the
> selected inode. If that descriptor path is unavailable, `run` reports the exec
> failure and refuses to retry the command's original path. A script runs by
> its path instead, so the target account needs search permission on every
> directory of that path and read permission on the script itself (the
> interpreter opens it by path); without them the run fails with the exec
> error, for example `Permission denied`. The script runs by its resolved
> path: a symlinked script sees the link target as `$0`, not the spelling
> typed on the command line, which matters only for tools that dispatch on
> their own name. The path is re-verified at the barrier rather than pinned:
> a script whose path no longer names the opened file is refused at the
> barrier instead of running unchecked. A path replacement landing between
> that check and `execve` is not covered; only ELF execution stays
> descriptor-pinned.
> The sudo path runs
> the child as the invoker with the invoker's supplementary groups from the
> account database (glibc may return only the primary group) and home
> environment, as if the user had run the command directly:
> `HOME`/`USER`/`LOGNAME`/`SHELL` come from the invoker's passwd entry,
> `XDG_RUNTIME_DIR` from `/run/user/<uid>` when that directory exists and is
> owned by the invoker (otherwise unset), and `MAIL` is dropped (no passwd
> field names a mailbox).
> `-v`/`--verbose` prints the restored identity as one stderr line,
> `running <cmd> as <user> (uid <uid>) (groups and home restored)`; without it
> `run` stays quiet about the identity. An account the observer cannot resolve
> refuses with a plain message before anything starts.
> `--user <name|uid>` (root only, like `strace -u`) starts the command as
> that account instead of the invoker, with its groups from the account database
> (glibc may return only the primary group) and home environment from its passwd
> entry; only `root` or `0` select uid 0; any other name or spelling
> resolving to uid 0 is refused as an unknown account. Without root, for an
> unknown account, when its group list cannot be resolved, or for a set-id
> observer it refuses with a plain message (exit 2), and `-v` prints
> `running <cmd> as <user> (uid <uid>)`. A sudoers grant of `p11scope run` is a
> root grant: `--user` lets that user start commands as any account, including
> `--user root`, where capless uid 0 still owns root files (as owner it can
> chmod and rewrite root-owned files such as `/etc/shadow` or `/etc/sudoers`)
> and user namespaces restore privilege; do not delegate it. When the
> observer
> binary instead carries file capabilities (`setcap
> 'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep'`),
> it runs unprivileged with its groups intact: BPF attach succeeds and
> group-gated providers (e.g. opencryptoki's group-owned shared memory) keep
> working under observation. Such an observer starts in the loader's
> secure mode, which unsets `LD_*`, `TMPDIR` and similar variables before
> the child inherits the environment. Measured 2026-09-15 on Fedora 44
> (6.19) and Ubuntu 22.04 (5.15). Use the
> [privileges guide](#privileges-per-environment) for current capability
> requirements.

### Capture tuning: `--ring-bytes` and `--drain-interval-ms`

Two flags trade burst headroom against drain rate; both accept profile, trace,
and run, and both are disclosed in every JSON report's `capture` block as
`ring_bytes` / `drain_interval_ms`, so a report always says what tuning
produced it.

- `--ring-bytes <n[K|M]>` — the EVENTS ring buffer size: a power of two from
  4K to 64M (default 32M, one ring per capture, held as about 34 MB of
  locked kernel memory). `--mode metrics`, with or without `--counter-mode`,
  writes no per-call records and keeps a 4M default. The observer maps the
  ring twice into its own address space, so reported RSS (`ps`, and
  `scheduling.resource.max_rss_kb`) includes about twice the ring size
  (about 64 MiB at 32M, about 56 MiB more than the earlier 4M default)
  without using that much memory: the ring's
  pages are charged once, as the locked kernel memory above. A larger ring absorbs call bursts without loss; a
  smaller ring overflows sooner. Overflow never corrupts counts — the
  aggregate maps are the count authority — but it is disclosed as `event_loss`
  with a `PARTIAL` verdict instead of `COMPLETE`. A profile record is 376 B
  with its header and a counted call writes about one, so the ring holds
  ring size / 376 records: the 32M default holds about 89,200, which
  covers an observer stall of about 170 ms at 528,000 calls/s (the fastest
  rate measured on a hosted CI runner) or about 470 ms at 190,000 calls/s.
  If `event_loss` is nonzero under very heavy call rates, raise the ring
  up to 64M.
- `--drain-interval-ms <n>` — the frame interval: 5 to 60000 ms (defaults:
  profile 1000 ms, trace 200 ms). A shorter interval refreshes discovery,
  aggregate maps and live output more often, with more observer CPU cost.
  The profile live display redraws (clear screen, then the frame) only when
  stdout is a terminal; into a file, a pipe or a service log it writes
  nothing per frame and prints the final frame once, as plain text.
  Events drain on every loop tick. The frame interval does not delay a
  `run --pause` stop. While a pause epoch is armed, the loop checks for a
  pending stop on every loop tick (every 2 ms when idle; one map read between
  frames) and services it at once. Busy ticks can spend up to 50 ms draining
  events, and trace ticks can spend up to 250 ms writing output, so the check
  is not a fixed wall-clock polling guarantee. The stop's 500 ms deadline is
  unchanged.

```bash
# Burst-heavy workload: bigger ring, faster drain.
sudo p11scope profile --pid <PID> --ring-bytes 64M --drain-interval-ms 100 \
  --duration 60 -o observed-profile.json
```

The induced-gaps gate (`scripts/verify-induced-gaps.sh`, gap 3/3b) proves both
directions: the small-ring build and the default build with `--ring-bytes 4K`
produce the same disclosed event-loss evidence with exact counts.

Measured loss rates, from `scripts/bench-overhead.sh` runs (1M back-to-back
calls; see "Overhead (measured)"). With the then-default 256K ring,
`profile` (1s drain) lost 991,290-991,350 of 1,000,000 events (99.1%+), and
`trace` (200ms drain) wrote only 122,348-145,383 lines. With the current
4 MiB ring (the default then, 2026-09-28), both lost nothing. No other `--ring-bytes`
value and no other `--drain-interval-ms` value has been bench-measured;
tuning beyond these two points is unmeasured, not tuned-down.

### Attested semantic capture

This is an explicit trust decision about the provider's function names and
offsets. Use a helper that can load the exact provider: a 32-bit provider
requires a 32-bit helper, and its loader/libc must be compatible. The observer
remains x86-64. The release builds the helper for glibc and for musl; use the
build that matches the provider's C library
([Install](install.md#install)).

```bash
# Run as an ordinary user. This helper loads and executes provider code.
p11scope-discover --module /opt/vendor/lib/pkcs11.so -o provider-manifest.json
```

Review the generated manifest against the provider you intend to observe.
Continue only when you accept its exact object, canonical function names and
offset claims; automatic discovery output is not independent attestation.
Then supply that manifest explicitly:

```bash
sudo p11scope profile --pid <PID> --module /opt/vendor/lib/pkcs11.so \
  --manifest provider-manifest.json --duration 60 -o observed-profile.json
```

The observer still applies object/table/provenance checks. An incompatible,
stale or ambiguous claim is not permission to guess semantics; inspect the
reported discovery evidence rather than treating a successful command exit
as semantic acceptance. A manifest does not recover calls before attachment.

With accepted semantics, the default `allowlisted` profile can report admitted
mechanism IDs and lifecycle evidence. **Every emitted mechanism has
`params: null` (marked `params_omitted: "policy"`), and `templates.operations`
is always empty under this policy.**
Those omissions are deliberate policy limits, not evidence that the application
used no parameters or templates. Candidate-provider testing and observed
application coverage remain separate evidence; neither certifies migration
compatibility for unobserved calls or undecoded parameters.

### Manifests from a library's symbols

Where p11scope should not (or cannot) run the library to find its functions,
`scripts/p11scope-manifest.py` writes a manifest from the symbols of the file
and of its debug file; it only reads them:

```bash
python3 -I -S scripts/p11scope-manifest.py /usr/lib/libfoo.so -o libfoo.json
sudo p11scope profile --pid <PID> --manifest libfoo.json -o observed-profile.json
```

A place from a manifest gets a hook only where the file exports that name or a
function starts there; other places are named in the report. The section below
says what the manifest holds and what the report says about it.

### Getter-only manifests (providers linked into a program)

`p11scope-discover` loads its target with `dlopen`, so it cannot describe a
program that has a PKCS#11 provider statically linked in and exports no
PKCS#11 symbol. Without help, `profile --pid` on such a program finds no
provider (`no provider files found, no functions watched`). A getter-only
manifest names just the provider's table getters by file offset;
the observer hooks each getter's return and reads the function table it
hands out at run time, so nothing about the table is trusted from the
manifest:

```bash
# Only reads the file (and its debug file); loads and runs nothing.
python3 -I -S scripts/p11scope-manifest.py /opt/app/bin/app -o app.json
sudo p11scope profile --pid <PID> --manifest app.json \
  --duration 60 -o observed-profile.json
```

`scripts/p11scope-manifest.py` (in the source tree, Python standard library
only) is short enough to read before use. It names the `C_*` functions that
have a symbol in the file or in its separate debug file (found by
`.gnu_debuglink` or build ID under `/usr/lib/debug`, or given with `--debug`),
with NSS's `NSC_` and `FC_` names and the second forms ending in `V2`, and
says by name what it did not find. An exported name need not be what the table
of the library holds, and a program can call either, so **every** place of a
name is written and the names with more than one are listed. p11scope hooks
all of them. In the manifest they are one surface of source `symbols`: a list
of places, a name once for each, which claims no table (a table of the running
program that does not hold them all is no contradiction). A place that
is neither in the table that p11scope reads itself nor exported by the file under
that name does contradict it: the report says that manifest and scan disagree.
When the scan's table holds none of the places, the report says that the provider
file is not confirmed from a second source.
Run the script as shown; it
refuses to start without `python3 -I -S`, so that no file beside it and no
add-on of Python is imported.
For a file with no such symbol but the three getters, as here, it writes a
getter-only manifest. The manifest need not be made where p11scope runs; it
only has to be made from the same file:
`python3 -I -S p11scope-manifest.py -o m.json ./lib.so:/usr/lib/lib.so`
reads `./lib.so` and names it `/usr/lib/lib.so`; several files and paths
(`-d DIR`) give one manifest each. It exits 1 when a file has no PKCS#11
function symbol and 2 on a usage or file error, and never replaces a file
without `--force`.
You can also write the manifest yourself: it is a
`p11scope-manifest/6` document whose `getters` array holds
`{"name": ..., "resolution": {"status": "resolved", "object": ID,
"file_offset": N}}` records with `surfaces: []`; the field is optional and
manifests without it are unchanged. Each name must be one
of the three standard getters or their NSS forms (`NSC_...`, `FC_...`); one
name may stand at several places. A getter must resolve to the `module_path` object inside one
of its executable segments, and no two getters may share one location. Manifest trust is unchanged: the file is
pinned, its SHA-256 and identity must match the mapped program, and a
getter named beside a walked surface must agree with that surface's
record of the same function. `C_GetFunctionList` and `C_GetInterface` can
be named together: a function both tables share is one probe, so each call
is counted once whichever table it went through.

What you get: a call count for every table function, shown under its
standard-layout name and marked not proven, exact once the table's probes
are attached. The observer also memory-scans the manifest's program
object (`module_path`) for file-backed function tables, the same search
`--module <program>` runs, without narrowing the scan: a table found
there is attached at start, so a process that fetched it before the
capture is still counted. A table found only through its getter is
attached after the getter returns it, so calls the program makes through
it in that moment can be missed; every capture with a manifest that
names getters (a getter-only one, or one that also walks a surface)
therefore names that window (`calls made while probes were being
attached may be missing`, `unprotected_live_windows`) and reads
`PARTIAL`. When the scan finds no table in the program (one built at run
time) and a process that started before the capture never calls a hooked
getter while watched, its table calls are not counted and the report
names it at its exit or at capture end (`a process running before the
capture never called its hooked manifest getter`); start the capture
first (`run` starts the program itself). A provider object a process
loads later (for example with `dlopen`) is scanned at its loader hit and
its getters attach on the next tick. The names come from the standard
table layout, which a getter-only manifest does not prove, so attribution
is withheld (`semantic_unverified_slots`) and nothing is decoded: no
mechanisms, no arguments. `inventory --manifest` refuses a manifest that
names getters: inventory never hooks one. The
text coverage line still suggests `--manifest`; for a program
`p11scope-discover` cannot load, that hint does not apply. See
[known limitations](known-limitations.md#getter-only-manifests-count-tables-read-at-run-time).

### Discovery timing and optional offline discovery

The memory scan builds the initial attach plan. For an owned command,
`p11scope run` starts capture before releasing the child and can acquire a
provider loaded later. For an already running external process, a provider
loaded before attachment can still be
missed. If a suitable manifest was prepared while the same provider identity
was available, pass it
with `--manifest`; it is explicit operator attestation of exact accepted
function-name/offset claims, hash-matched against the pinned file, and
corroborated when the provider is already mapped. Scan-only discovery without
layout evidence is semantics-unverified and count-only, but aggregate counts/RVs/latency
remain available. A helper run after the fact cannot repair a missed capture window,
and `--manifest` remains the explicit-attestation path for that case.

Attach takes time to land (seconds for hundreds of probes), and the first
calls after a `dlopen` can fire before their probes exist — a workload that
exits in milliseconds can be gone before attach completes, even with
`--pause auto`. Measured FULL-default startup to the `capturing:` line on
4 vCPUs is ~4–7 s on 6.6+ (6.6.157 4.5–4.9 s, 7.0 6.25–6.6 s) but
~15–22 s on 5.15/6.1 (6.1.188 16.7–17.4 s, 5.15.221 17.0–20.2 s,
0-probe 14.8–21.5 s under host load). These are historical measurements;
stock non-Multi hosts are outside current live support, and none of these
numbers is a product cold-start SLA. The kernel verifies BPF loads; plan the
hold phase accordingly. Keep the workload alive past attach (a sleep/hold phase,
`LD_PRELOAD=<provider.so>` so the initial scan sees it, or long-lived
daemons via `profile --pid`). `run` holds the child at each loader hit
by default (`--pause auto`), and the release qualification captured
every call of a child that `dlopen`s SoftHSM2. With `run --pause never`
neither the command nor any of its child processes is stopped, so expect
their earliest post-load calls to be absent from the counts; pass it for
runs that must not be disturbed.

A stop can disturb a program: it can miss a time limit, another of its
threads may see one `EINTR` from a blocking call, and a shell or
supervisor that waits for it sees its child stopped. `profile`, `trace`
and `inventory` never stop anybody, and neither does `run --pause never`.
Only a program that writes into a library file with probes in it waits until
they are out ([KI-60](known-limitations.md#ki-60)); not with `run --pause never`.

`p11scope-discover --module <provider.so> -o manifest.json` is that optional
offline path. It executes provider code in its own unprivileged process; the
normal manifest-free path does not execute provider code. `--module` is also
optional and only narrows the memory scan to named providers. A `--module`
input that matched no mapped file is named in the report (text and JSON) as
an unmatched `--module` input; the capture still exits 0, like `inspect`'s
named skip — a path the observer cannot open may still match inside a
container target, so a missing path is disclosure, not a usage error.
See [When a named file is not the one in use](#when-a-named-file-is-not-the-one-in-use).
`p11scope-discover --module` must be an absolute path — a relative path is
refused rather than resolved against a surprising directory. Its `-o` file is
published the way a profile report is: a private (0600) temporary file beside
it, fsync, rename. An existing name that is not a regular file — a symbolic
link (even a dangling one), FIFO, socket, device or directory — is refused
and left as it was, and so is a world-writable directory without the sticky
bit. Unlike the observer's `-o`, the helper runs as the unprivileged operator,
so it resolves symbolic links on the way to the directory and accepts a
group-writable one: the directory is the operator's choice. `p11scope-discover --help` prints its usage on stdout and
exits 0.

For providers you do not trust, `--isolation isolated` fences the helper
before it loads the provider: the filesystem stays read-only except the
`-o` directory, which must be an empty dedicated directory (a Landlock
rule grants the whole subtree, so anything already there would be
writable); the only exception is the target name itself, which may
already exist as a single-link regular file (the rename-over case) — a
hard link, symlink or directory there is refused. Without `-o` nothing
is writable. IP networking, socket connect/bind, and
exec/mount/ptrace/BPF/io_uring/file-metadata syscalls fail with `EACCES`,
as do namespace creation (`unshare`, `setns`, `clone` with any
`CLONE_NEW*` flag) and `AF_NETLINK` protocols other than route (0);
`clone3` fails with `ENOSYS` so thread creation falls back to `clone`.
The terminal-input-injection ioctls `TIOCSTI`/`TIOCLINUX` and the
filesystem-mutation ioctl types fail too: btrfs (`0x94`, including subvolume,
snapshot, `FICLONE`/`FIDEDUPERANGE`/`FICLONERANGE`), `f` (`0x66`:
inode flags, verity, fscrypt), `X` (`0x58`: fsxattr), `v` (`0x76`:
versions), f2fs (`0xf5`), ocfs2 (`0x6f`: reflink) and FAT (`0x72`:
attributes). Reads in those types (such as `FS_IOC_GETFLAGS`) are
denied along with the mutations. The fence needs Landlock ABI 5 or newer and an
x86-64 helper; when either is unavailable the helper refuses before
loading rather than running weaker. A provider that needs a denied access
at discovery time fails plainly (a loader or getter error, or an
acquisition error recorded on its surface). The default `trusted` profile
keeps today's ambient behavior after the standard privilege drop.

The isolated profile is a damage-reduction fence, not a full sandbox.
It protects the host from the provider, not the honesty of the manifest:
the provider shares the helper process with the manifest writer, so a
hostile provider can shape what the manifest says about objects it
loaded. Residuals: the provider runs in-process as your uid, reads every file you
can read, inherits your environment (including any tokens) and
supplementary groups, and may lower their priority; on Landlock ABI
below 6 it may also signal your processes (ABI 6 and newer confine
signals and abstract Unix sockets to the fenced domain); terminal stdio
ioctls other than
`TIOCSTI`/`TIOCLINUX` still pass, as does `AF_UNIX` datagram `sendto`
without `connect`. Cross-process `/proc/<pid>/mem`, `/proc/<pid>/environ`,
`/proc/<pid>/maps` and `/proc/<pid>/fd` are all refused by Landlock
ptrace scoping (a fenced process reaches only processes in its own
domain), and the direct `ptrace`, `process_vm` and `pidfd_getfd` calls
are denied by seccomp on top.
World-readable entries such as `/proc/<pid>/cmdline` stay visible. Ioctls of
filesystems outside the listed types still pass until a later allowlist
lands.

Provider entry points are hooked through nine built-ins:
`C_GetFunctionList`, `C_GetInterfaceList`, `C_GetInterface`, and the same
three with the prefixes of NSS, `NSC_` and `FC_`. `--hook-symbol NAME[:ABI]`
adds one more symbol to hook; `:ABI` is `functionlist` (the default),
`interfacelist`, or `interface`, and may be repeated. It is accepted by
profile, trace, run, inspect, and inventory.

`doctor` has no module-specific probe lane. `doctor --module` is rejected as
unsupported instead of accepting and ignoring operator input; use
`p11scope inspect --pid <pid> --module <provider.so>` to list mapped providers.

### When a named file is not the one in use

An old or wrong path is easy to give: a snap or a package update leaves the
program on a new copy of the library. `inventory`, `profile` and `trace` say
so after their first look at the processes, and go on waiting:

```text
p11scope: --module /snap/firefox/9057/usr/lib/firefox/libsoftokn3.so: no process that p11scope read uses this file yet; waiting; in use is /snap/firefox/9322/usr/lib/firefox/libsoftokn3.so (firefox)
```

The part after `in use is` appears when a process has a file of the same
file name mapped. The line is printed once. A file that is loaded later is
captured as usual. An `inventory` without `--duration` looks once, and
`run` has not started its command at that point, so both say it only at the
end.

If no process used the file until the end, the text summary begins with the
same words (`--module ...: no process that p11scope read used this file; in use is ...`), in
every command. With `--key-operations`, when none of the named files was
used, the reason given names the file to use instead of asking for a longer
run.

A path through a symbolic link, such as `/snap/firefox/current/...`, means
the file the link leads to. In a container that shares the host's process
namespace (`--pid=host`), a path that exists only on the host is followed
through `/proc/1/root`; p11scope opens nothing else there than the file
named. If that is not possible the line says
`p11scope cannot follow this path from here`.

### Pre-arming providers with `--prearm-module`

Repeatable `--prearm-module <provider.so>` (profile, trace, run, inventory)
names a provider file to pin before any mapping and pre-arm its proved
offsets, so a provider that loads mid-capture is already held. It inherits
the command's scope: it never narrows the memory scan (that is `--module`)
and carries no function-name/offset claims (that is `--manifest`). One bad
path fails startup before any capture work. Pre-mapping attach still needs
proved offsets — an accompanying `--manifest` claim for the same pinned
file, the file's own standard PKCS#11 exports proved executable in held
bytes, or, except under inventory, the function tables that the file holds
in its own data; unproved functions attach only after ordinary scan corroboration,
with the gap disclosed. Records seen only through pre-arm stay
`Uncorroborated` and force `PARTIAL` until scan or manifest corroboration.

Under inventory, `--prearm-module` requires `--capture auto` or `native`
and is refused by name under `scan`. Inventory pins and retains the inputs
at startup, attaches their proved offsets through the inventory lane, and
reports one interval row per input in the top-level `prearm[]` section
(path, file identity, `mapped`, `watch`, `attached_at_ns`,
`unobserved_windows`); a never-mapped input carries a bounded watch that
ends at scope end. See the [inventory v1 schema](schema/inventory-v1.md).

### Observing only listed providers with `--module-only`

Repeatable `--module-only <provider.so>` (profile, trace and run)
turns discovery scanning off entirely: exactly the listed provider
files are pinned before startup, and no process is enumerated or
scanned (`scan_ms` reads `0`). File probes on a listed inode fire for
any process in the command's scope that maps it, including processes
started after the capture began; this works the same with `--system`,
`--pid` and `--cgroup`. A workload that loads a listed file
mid-capture is therefore covered; a provider that is never listed is
never observed. Under
`run`, the listed files pin and attach before the started command is
released from its start pause, and no settlement scan of the child's
mappings runs. The one whole-system walk that still runs is the
pre-arm witness presence check (a pidfd for `--pid`, a BPF task
iterator for `--system`/`--cgroup`): it tests only whether listed
files are already mapped, to prove pre-attach coverage, and never
admits a process or feeds discovery (`scan_ms` stays `0`). The
startup line names the mode (`discovery: module-only, N file(s); no
process scan for discovery`) and the report carries
`discovery_mode: "module-only"`.

The function tables of a listed file are read from the file before the
capture starts, through every way the file offers to ask for them
(`C_GetFunctionList`, `C_GetInterface`, `C_GetInterfaceList`, the `NSC_`/`FC_`
names of NSS), and every function is hooked before the first call. A table
entry that is not the exported function of the same name is hooked at both
places and counted once. `--module` with an absolute path reads the same way,
so `--prearm-module` beside it changes nothing. A listed file that cannot be
hooked at the start is asked again in each pass, and so is one that is written
over during the capture: it is hooked again once its new bytes hold still, and
the report keeps the gap. Only listed files get hooks:
when a table leads into a library that is not listed, the report names that
library under `modules_skipped` with `calls may be missing`. A table that a
program makes while it runs is not read; capture without `--module-only` to
follow one.

The boundary is the listed inode, nothing wider: a same-path copy
under another mount or inode (an overlay copy-up, another mount
namespace), functions resolved through a runtime-built table or getter
rather than the file's proved exports, and every unlisted provider
stay outside the capture and read as unknown, never as zero calls.
Per-module records keep the literal `uncorroborated` label (no scan
ran). A listed module counts toward `discovery_uncorroborated`
exactly when its pre-attach coverage is unproven — no
witness-ordering proof (`profile`/`trace`) and no pause-gate proof
(`run`) — and then also files a named `modules_skipped` gap, so the
capture reads `PARTIAL` with both causes named. A never-mapped watch
alone never proves coverage in this mode: no scan ran to establish
it, and a witness that found the file already mapped leaves the same
missing window. Proven modules' scan-dependent loader timing
(loader hits and initial-set capture/timing) does not gate the
verdict either. Everything else stays honest: `semantic_unverified_slots`
counts every unverified slot and `interface_selection` gates on
unresolved exports, so a capture of a file that exports only its table
getters reads `PARTIAL` naming that cause, while the rest reads complete;
loader state-read failures and unavailable
loader strategies gate the same way when they occur. Under
`run --pause never` no pause proof can form, so a used listed module
reads `PARTIAL` through the named gap even though its probes
attached before release.

`--module-only` is refused beside `--module`, `--prearm-module`,
`--manifest`, `--max-scan-pids` and `--track-short-lived`, and on
`inventory`, `inspect` and `doctor`. It combines
with `--exclude-module` (a listed file matched by an exclusion is
refused).

### Attaching to an existing Kubernetes pod

`scripts/attach-pod.sh` resolves a pod/container to its host cgroup and runs the
manifest-free `profile --cgroup` path from a node shell; the in-cluster
equivalent is the [DaemonSet](#kubernetes-daemonset). Neither copies a helper
or provider into the pod. The operator still needs node access and the
privileges described below.
On a node that itself runs in a nested PID namespace (kind, k3d), `--pid` is
refused and `--cgroup` captures are `PARTIAL` with the cause `pid_namespace`;
see [PID namespaces](#pid-namespaces).

The application may already have mapped the provider at an unrelated ASLR
address. That is expected: discovery converts each live table pointer to an
ELF object identity plus file offset, and uprobes attach to that object/offset
in the selected PID or cgroup. Virtual addresses never have to match.

The default scan reads the target's mapped table; it does not call into the
provider. File-data scans can miss tables held only in runtime allocation.
An observed getter return can supply such a table; when that evidence is
unavailable, use a manifest from `p11scope-discover` (see
[known limitations](known-limitations.md#runtime-built-function-tables-need-publication-evidence-or-a-manifest)).
The optional helper reconstructs a table in its own unprivileged
process and does not read or inject into the target. Its manifest is suitable
only when that independently reconstructed table describes the same hash-pinned
provider. Anonymous or JIT-generated targets and process-specific tables remain
outside this release's completeness guarantee. The kernel keys each accepted
uprobe to the pinned inode and offset, and the BPF scope guard runs before any
argument read.

Before loading provider code, the optional helper clears capabilities, uses
an unprivileged UID/GID and sets `no_new_privs`. An elevated invocation clears
supplementary groups when dropping to that identity (the invoking user, or
the `nobody` fallback for direct root); an ordinary non-root invocation can
retain its existing non-root groups. The module and output directory must be
accessible to that resulting identity. The helper preopens its own
`/proc/self/mem` for bounded reads and keeps Linux dumpability disabled while
provider code runs; it does not restore dumpability after changing IDs.
This is not a seccomp or Landlock sandbox. Library constructors and discovery
exports execute with that user's access, so use the helper only with code
you trust to run as that user. The observer never launches it automatically.

Both `profile` and `trace` require exactly one of `--pid`, `--cgroup`, or
`--system`; `--module` and `--manifest` are repeatable optional discovery
inputs. `--cgroup` matches that
cgroup and every descendant beneath it,
so pointing it at a container's or pod's
directory reaches the workload's actual nested cgroup. The path must be a
cgroup v2 directory (under `/sys/fs/cgroup`): any other directory, `/`
included, is refused with `not a cgroup v2 directory` before discovery, by
`doctor --cgroup` as well. `--system` requests
whole-machine capture with no cgroup path: the BPF scope gate admits
all tasks subject to the owner-health and config checks, and userspace
discovery sweeps `/proc` under the same `--max-scan-pids` cap (default 1024,
rarest providers first). Scope admission does not promise that every process
or call is captured (see the
[known limitations](../CHANGELOG.md#known-limitations)), and the whole-machine
scope shares the 2,112 attach slots with every ambient provider. Without
`--module`, a `--cgroup` or `--system` capture admits each provider whole,
in part when it does not fit whole, or not at all, by value: `--manifest`
providers, then providers with a corroborated function table, then heuristic
finds, proxy closure arrays last; smallest fresh demand first within each
class; heuristic finds and closure arrays may not use the last 528 slots (25%), kept
for corroborated providers found later. A refusal names what holds the slots,
the reserve, and `--module <path>` as the way to capture one provider, which
admits in discovery order as `--pid` and `run` do.
Per-process and per-module attribution is still recorded —
each retained generation keeps its own view and pins — and `capture.scope`
in the JSON report reads `"system"`. Fork children are admitted without a
destination check, and short-lived processes that exit between refreshes
count `pid_descendant_gaps` through the same bounded unmatched-exit ledger
as cgroup scope (overflow latches one lower-bound increment and `PARTIAL`).
With `--track-short-lived`, each novel unmatched exit also gains an
exit-time mapping verdict (`gap_exit_mappings` beside the gap count):
whether the kernel recorded a localized mapping of a watched provider
file by the process at some point while watched (`mapped`) or cannot
tell (`unknown`); the cells persist across unmap and exec, so `mapped`
never means the file was still mapped at the exit instant.
Multi-threaded exits and late watches read `unknown`; nothing here
proves a process did not map a watched provider.
Under `--system`, kernel file-open learning also catches the second
and later runs of one-shot tools whose provider no running program
holds: file opens are watched, opened files are proved from their own
held bytes, and provider files attach for all later processes. The
learned provider is listed with its path and the program that first
loaded it; that first use itself stays a named, missed interval.
`--module` and `--exclude-module` hold for these files as for any other: a
file they leave out is not attached and is no gap. When only programs too
short-lived for a scan opened an excluded file, the list of excluded files
does not have it; the exclusion is still not reported as one that matched
nothing. The
function tables a provider file holds in its own data are read from the
file, so a tool that lives a fraction of a second is counted too. A table
that is made while the provider runs, and a table's functions of another
library, are read from a running program; such calls of very short tools can
be missing
([KI-57](known-limitations.md#ki-57)). When learning is not available
(no fanotify privilege), that is a named gap, never a failed capture. Set `P11SCOPE_DISABLE_FILE_LEARNING=1` to turn
learning off (also a named gap); see
[Environment (`P11SCOPE_*`)](#environment-p11scope_).
File learning does not run under `--mode metrics`: without an explicit
`--prearm-module`, a metrics capture never attaches providers mapped
only by short-lived processes that exit before any scan examines them.
A metrics capture that loses short-lived processes reads `PARTIAL`,
never silently complete, with the `pid_descendant_gaps` cause, plus
the `metrics short-lived scope` gap row when any gap went
never-observed (all-admitted captures file no row: every admitted
process was scanned at admission; its pre-admission life stays
unobserved (PARTIAL)). For short-lived providers under `--system`,
capture in profile mode instead, or pass `--prearm-module PATH` for
each provider file so metrics watches it from before it loads.
The same limit reaches running programs: under `--system`, a program
that was already running without a provider and loads its first one is
found only when a periodic scan comes round to it, which can take
minutes. The text report says so on a line of its own; `profile` finds
such a provider sooner.
Any admission after the initial sweep, and any unmatched leader exit, keeps
the observation lossy by design: the process could have used an unattached
provider before admission left no trace (see the
[known limitations](known-limitations.md)). A forking workload,
or a `--system` capture with ambient process churn, therefore reports exact
counts with `PARTIAL` observation; the PARTIAL names the unadmitted processes.
`p11scope doctor` needs no scope flags for a system capture: its host
program preflight already covers the whole-machine lane.
`--duration` (bare
seconds or `30s`/`5m`/`1h`, up to 366 days) requests shutdown after the
given interval; a larger value is a usage error. Final
reporting and probe teardown follow, in that order: the report is published
at the stop gate's quiescence point, before any probe link is closed. The
`-o` file report is complete either way; the stdout report follows the
bounded slow-sink policy once a stop is observed — a stalled reader gets
whatever fits, the rest sheds with counters (an stderr note plus scheduling
evidence), and the exit code is unaffected. Closing
the links then runs in the background with a progress line on stderr about
once a second (`p11scope: cleanup 1200/4227 links released, 38 s`) and a final
`p11scope: cleanup completed, …` line (`cleanup incomplete, … uncertain` when
a close failed); with many attached functions this can take seconds. On kernels
without batched uprobe detach, when closing the links is expected to take at
least two seconds, one estimate line prints first (`p11scope: closing 4227 probe
links one at a time (no batched uprobe detach on this kernel); up to about 508 s,
progress follows`). A second
stop signal while the links are closing stops waiting: p11scope prints the
progress and `p11scope: cleanup incomplete`, exits with status 130, and the
kernel finishes the remaining closes as the process exits — the `-o` report
is already written and stays intact (stdout delivery stays bounded as
above).

Ctrl-C (SIGINT), SIGTERM and SIGHUP mean the same in `profile`, `trace`, `run`
and `inventory`:

- The first one asks for a clean stop and a complete report. A scan of the
  machine that is running begins no further process. The first scan of an
  `inventory` may go on until 1 s after the signal, because without it the
  report is empty; it shows what it looked at and how many processes it did not.
  `profile` and `trace` stopped during their first scan have nothing to report:
  they say so and exit with 1. Stopped while the probes are loaded, they load no
  further program, say "stopped before the probes were attached; no call was
  counted" on stderr and write a report without calls; one program is always
  loaded to its end, so the command ends in about 1 to 2 s, longer on a busy
  machine.
- A second one, of any of the three, cuts the rest short, also the writing of
  the report to a slow reader. It does not shorten the removal of the hooks of
  an `inventory`, which takes at most 10 s.
- Two within 100 ms are one: `timeout` signals both p11scope and its process
  group, and a service manager may send SIGHUP right behind SIGTERM.
- In the `inventory` dashboard Ctrl-C is a key like `q`: it ends the dashboard
  and is not counted as a signal.

`inspect`, `doctor` and `manifest` only look and attach nothing that stays: a
signal ends them at once, without output.

`run` captures the command with its child processes: before release the
child is placed in a dedicated cgroup under the observer's own cgroup;
that is the root only when the observer itself runs in the root cgroup,
so every descendant — `fork`/`exec` children, `sh -c` and `env`
wrappers, double forks — is born in the cgroup. The direct child is
held by the pause chain. Under `--pause auto` and `--pause always`
descendants are stopped too, but only briefly: the first time a member
of the run cgroup maps an executable file the capture has not seen,
the kernel stops it (`SIGSTOP`) before it runs that file's code. The
observer proves the file, attaches a provider's probes, and resumes
the member (`SIGCONT`), so even a short-lived descendant that
cold-loads the provider is observed from its first call. Each distinct
file costs one short stop for its first mapper; a hold that cannot
attach, and a stopped member the observer cannot pin or place in the
run tree, resumes after a limit of 1 s and files the learned-file gap
row. The limit is checked once per pass of the observer, so on a busy
machine the stop can last longer. So does a member whose file sits on a FUSE
mount (not opened while its server may be stopped; the
[known limitations](known-limitations.md) name the FUSE cases still
opened), and the row is
filed when the kernel refused any stop (table full, signal or file
identity refused). A member moved out of the run cgroup while
stopped is resumed too. Stopping ends with the capture loop: the hook
is switched off and detached before the final drain, and the observer
waits one RCU grace period for hook calls already running before it
resumes anyone, so no member is stopped while the observer settles.
If that wait cannot be proven, the run's watchdog sweeps for up to
1.6 s after the end instead (see the
[known limitations](known-limitations.md)); after a lost watchdog the
capture end resumes every member still stopped, also one whose membership
cannot be read (guarded by its start time), and files the first-use row.
A job-control shell inside the command can
see such a child briefly stopped (`CLD_STOPPED`), and other threads of a
stopped member may see one `EINTR` from a blocking call (`epoll_wait`,
`semop`, `sigtimedwait`, a socket read under `SO_RCVTIMEO`) after the
resume. When the kernel refuses the stop object, descendants are never
stopped: a short-lived descendant that cold-loads the provider teaches
the run its file for every later mapper, while the first mapper's own
calls made before the attach stay missing and the run reports
`PARTIAL` with `pid_descendant_gaps` plus the learned-file gap row.
`--pause never` stops no descendant either, and files no row for that:
a member's calls made before its probes attached are missing, and the
report names them as it does for any late attach (`PARTIAL`, the
unobserved window of the module, `pid_descendant_gaps` for members that
retired first). Where a member retired before it was looked at, or a
file was learned after its first use, the short report adds that
`--pause never` held no child process and that `--pause auto` holds them.
Use `--pause auto` to count them. The one wait that
stays under every policy is before the command's own `exec`: the command
starts only once the hooks are there.
The run also learns the transient member's decoded provider tables,
not just its file: when a short-lived descendant maps a getter-only
provider (hidden table symbols, nothing to pre-arm), the owned-tree
watch scans it and the decoded tables persist as run inputs, so
later mappers' table calls attach without waiting for frame
admission. Those per-function counts carry standard-layout names from
two evidences: getter-only tables stay names-only and unproven
(attribution withheld, never decoded), while file-scanned learned tables
with interface-linkage standard-layout evidence are semantic-authorized
under the standard-layout scan policy and may decode their mechanism
arguments (mechanism types are approved v3 data; values outside the
registered registry count only, never publish). Calls made before the tables
attach stay missing inside the module's disclosed
`late_discovery`/`mapped_unattached` window. The learned-table store
holds 32 modules beside the 32 learned files; past either cap the
refusal is named and counted (`learned_cap_skipped`).
Pass `--prearm-module` for the provider when the very first mapper's
calls must land then too. (`sudo`/`setuid` inside the command cannot elevate under the
child's `no_new_privs` hardening, so privilege hops are not a
supported shape.) The run still ends with the direct child's exit:
descendants still alive are handed back alive, never killed, and
disclosed by count (`evidence.run_tree_handed_back` with a `run
process tree` gap entry; `PARTIAL`). A retained nonempty cgroup names
its leaf on stderr (the full path only under `-v`) so the operator can
remove it after its members exit; a crash can leave an empty run cgroup
behind until the session ends. A descendant that was held until its
functions were hooked, or that uses only files that are hooked, misses
nothing and is no gap. Others that retire between admission
passes count `pid_descendant_gaps` like cgroup scope (same bounded
ledger, same lossy-by-design rule, one gap per process generation), and
an end-of-run sweep counts one more for each descendant still waiting
for admission whose exit has not drained when the capture ends (each
pending generation once), so under `--pause never` a forking workload with
prearmed or already-attached providers reports exact counts with `PARTIAL`
observation; unprearmed cold grandchildren may show missing calls; see
the [known limitations](known-limitations.md). With `--track-short-lived`,
the direct child's own execs group by linkage (`target_exec_hints` beside
the gap counts) while descendant gaps carry no hints. Without permission to
create the cgroup, `run` observes only the started command itself and
names the gap; `capture.scope` reads `cgroup` for the tree scope, `pid`
when degraded. The run-cgroup leaf name (random `p11scope-run-*`, never
a PID) is published in `cgroups[].label`; the full path is printed on
stderr only under `-v`, in the retention notice. A workload sub-cgroup
below the run publishes from the `p11scope-run-*` component on (never the
UID/session slices above it).

sudo p11scope run --pause auto --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
  --prearm-module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -o tree.json -- \
  sh -c 'pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L'

Ctrl-C, SIGTERM, or SIGHUP ends a capture cleanly (final frame printed, `-o`
file written) instead of aborting it. When a step of the capture fails
internally, p11scope still tries to write the `-o` report from what was
captured, whether the stop was a signal, the command's own exit or
`--duration`, and the report reads `PARTIAL`:

- A failed final discovery batch is the `terminal discovery drain` gap (also
  counted as one discovery truncation); the run otherwise ends as usual.
- A failed capture loop is the `capture loop` gap; p11scope then exits
  nonzero with the error on stderr.
- A failure while waiting for in-flight calls to finish at the stop seals the
  report with stop quiescence `unproven` rather than a named gap.
- A child whose final status cannot be settled seals the report with that
  status unknown (`child_still_running` absent in `run` documents, plus a
  named gap); p11scope then exits nonzero with the error on stderr.
- In `profile` and `metrics` modes, a failed final snapshot seals the
  report from the last good snapshot with a named gap for the failed read
  (the terminal counts are stale as of that snapshot); p11scope then exits
  nonzero with the error on stderr. A run that never acquired a snapshot
  still seals its report: the function table is empty,
  `evidence.snapshot_failure` names the failed read, coverage is never
  complete, and p11scope still exits nonzero.
- In `trace` mode, a counter that cannot be read is named in
  `evidence.legacy_collection` and the rest stays exact. When the counters
  cannot be read at all, `evidence.snapshot_failure` names the failed read.
  EVIDENCE is written to the `-o` report when one is requested, and to
  stdout under `-v` (or `-o -`); the per-call lines already streamed stay
  exact. A failed terminal loss report is a named gap with unknown loss
  accounting. After either of the last two p11scope exits nonzero with the
  error on stderr.
- A failed terminal pinned-object revalidation seals the report the same
  way, with its own named gap, instead of discarding it; p11scope then exits
  nonzero with the error on stderr.

The terminal gaps above use the existing generic `skipped` pair in JSON
(`discovery subject` / `discovery unavailable`), except a run that never
acquired a snapshot: its gap is `evidence.snapshot_failure` alone, with no
`skipped` entry. The specific failed read is named on stderr and in the
returned error.

In every case the error names every failed step.

A stop that arrives during `profile` or `trace` startup, before anything is
attached (discovery can take seconds), is honoured at the next startup
check, and discovery itself begins no further process: exit 1 with `interrupted by SIGINT during startup`, no
report, no temporary file left behind, and a previous trace `-o` file
left as it was. Under `run`, a child the pause holds
stopped is resumed before the observer signals it or hands it back. The stop
signal is forwarded to the child's process group; a child still alive gets
SIGTERM 5 s later and SIGKILL 5 s after that, so settling it takes at most
15 s (a second stop, Ctrl-C or SIGTERM, sends SIGKILL at once). A hangup — a closed terminal or
a dropped ssh session — is handled exactly like SIGTERM, with the same outcome
and exit status, as long as p11scope itself inherited the default SIGHUP
disposition. An inherited ignore (`nohup p11scope ...`) is preserved, so the
capture keeps running after logout. SIGQUIT keeps its default disposition
(core dump, for debugging). SIGKILL cannot be handled: if the observer is killed that way there is no
final frame and no `-o` file. The observed program still survives: the child
arms `PR_SET_PDEATHSIG` to SIGCONT, so a child the pause holds stopped
resumes when the observer dies, while a running child never notices. A
descendant held at its first map is resumed by `run`'s watchdog: a small
`p11scope` process in its own session, outside the run cgroup, started after
the hook attaches and before it can stop anyone. When the observer dies without
its cleanup the watchdog sends SIGCONT to every stopped member of the run
cgroup tree except the direct child (pinned by pidfd, rechecked as stopped and
as a member). The walk is bounded: 256 cgroups, 8 levels deep and 4 MiB per
`cgroup.procs` list. Its sweeps are scheduled between 0 and 1.6 s after the
death (a slow sweep delays the later ones; measured: every member ran again
0.2-0.5 s after a SIGKILL under load); then it exits. A capture end that could not resume a
member itself leaves it to the same sweep. That sweep also resumes a member the
user had stopped on purpose; it does not see a member moved out of the run
cgroup. If the watchdog itself is killed, the observer stops stopping and
resumes every held and pending member at once; one it cannot pin or verify
is resumed by number, only while its start time precedes its stop, and a
member resumed before its provider attached files the learned first-use gap
row. Killing the observer and the watchdog together
(`pkill -9 p11scope`, a kill of a cgroup holding both, the OOM killer taking
both) is not covered: the watchdog's own session keeps a terminal hangup or
Ctrl-C away from it, but nothing resumes a member then; check the tree with
`ps` after such a kill and send SIGCONT to a member left stopped. A suspended
or hung observer is not dead: after Ctrl-Z (or a hang) the watchdog keeps
waiting, and a member held at that moment stays stopped until the observer
runs again (`fg`); the 1 s limit counts only while the observer runs. Its own
session leaves its process group already orphaned, so the kernel sends no
hangup when the observer dies. A capture error likewise hands a live child
back running — exit 1 names the error and the surviving PID — instead of
killing it, and so does an expired `--duration` whose pause cleanup failed.
Only a stop the operator requested, an expired `--duration` with
`--kill-on-timeout`, or a child still behind its pre-exec barrier is ever
terminated by the observer.
The owned command starts with the signal dispositions p11scope itself
inherited: a SIGINT, SIGTERM, or SIGHUP ignored on entry stays ignored
across the fork (`nohup` ignores SIGHUP; a background job of a
non-interactive shell starts with SIGINT and SIGQUIT ignored), so the
observed program behaves as if started directly. The exception is
SIGPIPE, which the observer's runtime ignores before `main`: the child
resets it to the default, matching `std::process::Command`, so a command
that writes to a closed pipe dies by SIGPIPE instead of seeing EPIPE errors.
If the run is stopped or times out while the
command is still being handed to the child, the child is killed at once,
never resumed, so a command that had not already started never runs. A stop
still waiting for its pause cycle when the capture ends is reported as
`pause: partial`. Under `--pause auto` an engine-incomplete cycle re-arms
after resuming the child, so a later loader hit is paused like any other;
each incomplete cycle stays a counted partial attempt while the chain
continues, and four straight incompletes retire the chain with a counted
named gap (the retirement count is
`evidence.pause_engine_incomplete_retirements`). A thread of the child that
ends while it is being stopped is left out. When a stop cannot be completed, or
the child cannot be seen to run again, `--pause auto` wakes it once more, goes
on without that stop and counts a partial attempt. It ends the run only when the
child cannot be woken. Under `--pause always`
the run fails instead (exit nonzero with the pause error), but the calls
already captured are still written to the `-o` report, which reads
`PARTIAL`; every counted shape reads `pause: partial`, never
`pause: sigstop` — the one exception is a lifecycle failure that lands
with no attempt open after an earlier cycle already confirmed (its
counters keep the confirmed shape, but `evidence.pause_refused` still
names the refusal). A `--duration` child is terminated
rather than handed back. A
signal that lands inside an active `auto` pause cycle (which has a 500 ms
deadline) cancels that cycle instead: the child is resumed, the cancelled
attempt counts one partial, and the run ends by signal with its report
rather than an error. Under `--pause always` the same stop still ends the
run with a `pause coordination cancelled` error (exit nonzero): required
pause protection that cannot complete refuses rather than passing as a
paused capture. The report of what was captured is still written, reads
`PARTIAL`, and does not claim a confirmed pause. The sealed report says
the refusal explicitly: `evidence.pause_refused` names why the pause did
not hold (`interrupted` when a stop landed while protection was active,
`refused` when the protection could not be completed), and the text
report carries one plain `pause refused: ...` line.

A `--cgroup` capture sweeps every member's mappings, then deep-scans at most
1024 members per pass, rarest providers first; past the cap the capture
publishes a skip naming the bound. Kernel threads never count toward the
cap (they have no user address space and cannot call a provider). The
default is 1024 by the 2026-11-12 guard round: the raised cap stays
now that the fd wall is fixed at the cause — the capture raises its
`RLIMIT_NOFILE` soft limit to the hard limit at startup (effective value on
the `-v` log) and holds a fixed fd reserve so fanotify/file learning and
later attaches never hit `EMFILE`; when the reserve would be breached the
remaining views wait for the next tick instead of failing. 2048 still needs
a clean re-measure on the reference host and stays behind the flag.
`--max-scan-pids <n>` sets the cap:

sudo p11scope profile --cgroup /sys/fs/cgroup/... --max-scan-pids 1024 --duration 60 -o observed-profile.json

Views without an executable (kernel threads) and static executables are not
loader-arming candidates and no longer count as `unavailable`: arming returns
a silent NotArmable outcome, retried next tick like any unarmed view, while
genuine arm failures still mark and record as before.
Memory scans treat the same shape the same way: a process whose maps read
0 bytes and whose stat flags carry PF_KTHREAD scans as verified absence (no
modules, no skip), so kernel threads no longer force system captures PARTIAL.

For cgroup event captures, `task/task_newtask` records ordinary non-thread
creation as a semantic hint and may preserve the parent's proven state while
the child is refreshed; the creator event itself does not increment
`pid_descendant_gaps`. `CLONE_INTO_CGROUP` never inherits state at the hint
boundary. The counter is destination-authenticated by successful membership
refresh admission and by a scoped leader-exit record that cannot match an
admitted generation, with each generation or unmatched exit counted once.
When the bounded unmatched-exit ledger is full, a novel unmatched exit latches
one lower-bound overflow increment. If admission already counted the gap,
coalescing overflow marks `PARTIAL` without another increment. Replayed or
further unremembered exits do not increment again. With
`--track-short-lived`, each novel unmatched exit also gains an exit-time
mapping verdict (`gap_exit_mappings` beside `pid_descendant_gaps`):
whether the kernel recorded a localized mapping of a watched provider
file by the process at some point while watched (`mapped`) or cannot
tell (`unknown`); the cells persist across unmap and exec, so `mapped`
never means the file was still mapped at the exit instant.
Multi-threaded exits and late watches read `unknown`; nothing here
proves a process did not map a watched provider.
Arbitrary enter-then-migrate-out before refresh or exit remains outside the
`COMPLETE` and runtime-qualified claims; no migration subsystem is provided.
PID scope remains exact and does not attach process-creation tracking.
Under `--track-short-lived` it additionally groups the named target's
own execs (`target_exec_hints`); it still tracks no other process.

Before either command attaches, every accepted object from the scan or an
optional manifest is opened once and pinned by file descriptor. The whole-file
SHA-256 is taken at pin time; manifest identities are matched against it (and
build-id when present). `fstat` (inode, size, ctime) is re-checked before and
after attach and during capture. Attach is refused if that identity changes; a
change during capture sets `evidence.provider_changed`, forces `PARTIAL`, and
shows " · provider changed" on the live line. Renaming over or unlinking the
pinned inode is reported by the same conservative check.

Inputs and outputs follow opposite symlink rules. Inputs the operator names
or the scan selects — `--manifest`, provider objects, `p11scope-discover
--module` — follow symbolic links, because real providers are routinely
reached through versioned `.so` links; what is trusted is the regular file at
the end, pinned by descriptor and identified by device, inode and SHA-256 as
above. A manifest is read whole from that descriptor, and a read whose length
differs from the file's size (the file changed while it was read) is refused.
Outputs never follow a symbolic link at the final name: `-o` (see
[More capture options](#more-capture-options)), `--event-log` (live file and
rotations), and `p11scope-discover -o` refuse one and leave it as it was.

The capture retains each selected process generation through its last target
access and through attach, checking it immediately before and after session
creation. A named PID mismatch is fatal. A changed/disappeared cgroup member is
bounded `PARTIAL` evidence: only that retained view's claims are removed, and
the plan is rebuilt from stable already-opened inputs without reopening files,
rehashing, or renewing discovery budgets. Ordinary-file candidates merge only
after comparable opened-file identity and digest agree; an incomparable
collision group fails closed. The same file observed through two mount
namespaces (a container sharing the host's provider) merges by open-file
identity plus digest instead of failing the group. The existing overlay-only
byte-identical collapse is the sole heuristic exception and publishes
uncertainty that forces `PARTIAL`.

When a provider file is copied up while mapped — the merged path names the
fresh upper file but a process still runs the stale lower bytes — the kernel
VMA witness proves which mapping runs which file, and the capture attributes
each side separately: one module row per file, both under the merge path,
with the lower file's row carrying `"layer": "pre_copy_up"` in JSON and
`(file before copy-up)` in verbose text. Stale-mapping calls count on the
lower row, fresh calls on the upper row. The lower candidates come from the
target's already-read mount table and spend from the same per-scan witness
budget; when the proof fails or the budget is spent, the mapping keeps the
named `original_file_unproven` gap instead of joining. Lowerdir host paths
are never published.

**Historical pre-terminal-drain output**, `profile --mode metrics` against a
SoftHSM2 workload (`scripts/verify-attach-e2e.sh`). Current written captures
end `COMPLETE` only when the stop gate proves the final drain, as explained
below:

```
FUNCTION                        CALLS    ERR      p50~      p95~      p99~ IN-FLIGHT
C_GenerateRandom                  100      0     2.0µs     2.0µs    16.4µs         0
C_Digest                           50      0     2.0µs     4.1µs     4.1µs         0
C_DigestInit                       50      0     2.0µs     4.1µs    65.5µs         0
...
Evidence: 136/136 probes attached · 68 slots · 0 aliased · 0 skipped · 0 in-flight → COMPLETE
```

A current capture's coverage line names why it is `PARTIAL`, grouped by the
same classes `evidence.gap_classes` publishes, in plain words: for example
`coverage: partial - counts complete since probes attached; mechanisms and sessions of 4 calls were not read,
the function names are not confirmed (a --manifest that agrees with the tables of the file confirms them)`
for a scan-only capture of a provider with a non-standard table
(`verdict_detail: "attribution_only"`: counts are exact, but arguments were
not read), or
`coverage: partial - calls may be missing (12 call records lost)` for a lossy
one (`"concrete_gap"`). `coverage: partial - end of capture not fully
confirmed (last calls may be missing)` means nothing concrete is behind the
verdict (`"clean_but_unproven"`): the stop gate did not prove the final drain
(see `evidence.stop_quiescence`). An owned run whose command ran ahead of
probe attachment without pausing says
`coverage: partial - the command loaded its provider before probes attached;
rerun with --pause auto`. Since 0.7.0 the default is `--pause auto`, so
this line appears only when the run did not pause (explicit `--pause
never`). With `-v`, each plain reason is paired with its
machine cause name, and the `Evidence:` line repeats the same verdict
reasons after the probe and slot counts. A `COMPLETE` verdict reads
`coverage: complete since the probes attached`: what a running process called
earlier is not counted. `--manifest` still matters only for providers with
non-standard tables, whose layout the scan cannot verify on its own.

When calls fail, the profile text says why: an `ERROR REASONS:` section
after the function table lists each failing function's return codes by
name with counts (`C_Login: CKR_PIN_INCORRECT x3, CKR_USER_NOT_LOGGED_IN
x1`). Concise output keeps the top three reasons per function with an
`and N more` tail; `-v` lists every distinct code. Unregistered vendor
codes render as verbatim hex. JSON carries the same names in
`functions[].rv_names`, keyed by the same hex strings as `rv_counts`
(see [the v3 schema](schema/observed-profile-v3.md)).

**Historical pre-terminal-drain output**, `trace` against the same workload
(`scripts/verify-attach-e2e.sh`'s harness, captured while writing this doc —
`sess#N` is a per-capture pseudonym, never the provider's raw session handle):

```
22:25:03.790862 pid 431682 tid 431682 sess#1 C_OpenSession → CKR_OK 4.3µs
22:25:03.791056 pid 431682 tid 431682 sess#1 C_DigestInit 0x250 → CKR_OK 155.3µs
22:25:03.791069 pid 431682 tid 431682 sess#1 C_Digest → CKR_OK 9.8µs
22:25:03.791885 pid 431682 tid 431682 sess#1 C_CloseSession → CKR_OK 3.7µs
EVIDENCE {"table_entries":68,"slots":68,...,"completeness":"COMPLETE"}
```

Trace `pid`/`tid` values are the kernel's, numbered in the initial PID
namespace; they equal the PIDs `/proc` shows only when p11scope runs in that
namespace, which `evidence.pid_namespace` states (see
[PID namespaces](#pid-namespaces)).

Every trace report ends with the same machine-readable evidence object used by
profile output. The `-o` file always carries it; default stdout omits the
multi-kilobyte `EVIDENCE` blob and keeps the stream concise, while `-v`
restores it there. With `-o -` stdout is the report, so it keeps the
record at default verbosity too. If the ring buffer drops events, trace
also emits an explicit
`LOST n events` line rather than silently under-reporting — see
[Overhead](#overhead-measured) for when that actually happens.
Immediately before `EVIDENCE`, trace emits one aggregate-only
`COUNT_EVIDENCE {"stats_entered":…,"stats_returned":…,"raw_calls":…}` line,
on stdout at every verbosity:
the STATS fields include completed and in-flight calls, while `raw_calls`
counts every well-formed non-fork event consumed before truncation.

`slots` and `active_slots` in that evidence object (and in the live `profile`
line's `N slots (M active)`) answer different questions. `slots` is every
endpoint slot the capture has ever allocated: the plan is append-only, a slot
is never reused, and a target exiting, a failed live attach or replacement,
or a lost process generation all retire slots without giving them back — so
`slots` only grows. A service that restarts ten times over a 68-function
provider can end with `"slots":680`.

`active_slots` is the plan's active set right now, when the report is
written — it is not capture-lifetime history like `slots` is. While a
`--pid` target keeps running with everything attached, the two fields read
the same (`68`/`68`). An ordinary exit, a failed live attach or replacement,
and a lost generation can reduce `active_slots` — never `slots` — so each
only ever grows `slots - active_slots`; that difference is not a churn
count and cannot say how many restarts happened, since an exit or a failed
attach grows it.

Whether an exit drives `active_slots` to 0 depends on how the target was
pinned. A scan-only target's object is pinned to the process view that
mapped it, so its exit retires every slot that object held. A
`--manifest`-attested object stays pinned independently of any one process
view — the manifest's own claim on it survives the exit — so `active_slots`
keeps reading equal to `slots` afterward. The historical captures above are
exactly that manifest-backed case (`scripts/verify-attach-e2e.sh`'s
`observed` lane, run with `--manifest … --pid`), so if regenerated today
they would still read `"slots":68,"active_slots":68` in JSON and `68 slots
(68 active)` on the live line, not `0` (the historical output itself
predates `active_slots` and shows only `slots`). The same script's
`observed-scan` lane (manifest-free, memory scan only) exits the identical
kind of workload without a manifest and ends `68`/`0` instead.

### Kubernetes DaemonSet

`deploy/k8s` runs the observer as a node DaemonSet: one idle pod per node
that captures a target pod on request. The operator resolves the pod UID with
their own credentials; the observer resolves it to the pod cgroup from the
node's cgroup tree and runs the same manifest-free `--cgroup` capture as
`attach-pod.sh`. The observer has no API token and no RBAC.

```bash
UID_=$(kubectl -n my-app get pod my-app-0 -o jsonpath='{.metadata.uid}')
# OBS: the p11scope-observer pod on the target's node (spec.nodeName)
kubectl -n p11scope exec "$OBS" -- k8s-profile-entry --pod-uid "$UID_" --command doctor
kubectl -n p11scope exec "$OBS" -- k8s-profile-entry --pod-uid "$UID_" -- \
  --duration 60 -o /tmp/capture.json
kubectl -n p11scope cp "$OBS:/tmp/capture.json" capture.json
```

Privileges, each removed in turn on kind and shown to break or degrade the
capture (kernel 7.0, `perf_event_paranoid=4`; table and reasons in
[deploy/k8s/README.md](../deploy/k8s/README.md#privileges-and-why)):
`hostPID`, `CAP_SYS_ADMIN` (measured with the self-probe on
`perf_event_open()`; the current self-probe attaches through uprobe-multi
links instead, so with it held, `CAP_BPF`/`CAP_PERFMON` add nothing),
`CAP_SYS_PTRACE` (target `/proc/<pid>/mem`), `CAP_DAC_READ_SEARCH` (the
memory scan, and providers in directories only their application can read),
and a read-only hostPath of `/sys/fs/cgroup`. No bpffs, tracefs, debugfs or
BTF mount, no `privileged: true`, no hostNetwork; read-only root, seccomp
`RuntimeDefault`. The five-capability minimal set is expected to replace
`CAP_SYS_ADMIN` at any paranoid on the default lane — measured at host
level on both Ubuntu-style hardened sysctls and Fedora defaults, but
the kind removal is not measured here, so the shipped manifest
keeps its grant; check with `--command doctor`.
Do not drop `CAP_SYS_ADMIN` without adding `CAP_CHECKPOINT_RESTORE`:
`inventory` attributes callers past the scan cap through
`/proc/<pid>/map_files`, which needs one of the two, and otherwise reports
them as `map_files_unavailable`.

The hardening narrows the surface, not the power: the observer pod is root on
its node. With hostPID, CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH it reads and
writes the host root through `/proc/1/root`; CAP_SYS_ADMIN allows `setns()`
into host namespaces and remounting the cgroup mount read-write (all measured
in kind). Because the DaemonSet runs on every node, anyone allowed `pods/exec`,
`pods/attach`, ephemeral containers, or pod/DaemonSet writes in the `p11scope`
namespace is root on every node: grant those to node administrators only
([deploy/k8s/README.md](../deploy/k8s/README.md#who-may-exec-into-the-observer)
has an example Role). The entry script refuses a missing hostPID or
unreadable target memory with a named error instead of an empty capture.

`scripts/kind-e2e.sh` is the committed end-to-end test: it builds everything
from the tree, creates and deletes its own kind cluster, applies
`deploy/k8s/` as documented, and checks exact ledgered counts in two
concurrent per-pod captures of pods sharing one provider, a non-root pod with
a private provider, `trace`, an idle negative control whose process is proven
visible, and `inventory --system` callers.

Limits that matter in pods:

- **PID namespaces (DR-30).** p11scope has no `NSpid` translation: BPF sees
  initial-namespace PIDs, `/proc` shows the observer's own view. With
  `hostPID` on an ordinary node these are the same. When the node itself runs
  in a PID namespace (kind, k3d, sysbox) they differ, and p11scope says so:
  `profile --pid` is refused with `pid-namespace-mismatch:`, every report
  carries `pid_namespace` with the `pid_namespace` observation cause (lossy,
  `concrete_gap`), and `doctor` reports `PID scope unavailable`.
  `--cgroup` counts (the entry script's `--pod-uid`) stay exact inside
  a PID namespace; see [PID namespaces](#pid-namespaces).
- `inventory` usage is counted per edge since v0.3.0: the native lane
  records which caller image used which module and how many entries it
  observed (a saturating lower bound at pass resolution, never per
  function or per call time), and needs the observer's BPF privileges;
  without them `--capture auto` falls back to callers and mappings with
  a named gap.
- Results live in the pod's `/tmp` emptyDir: copy them out before a rollout.
  Nothing else persists between observer pods, and a capture running during
  a rollout is lost.

### More capture options

- `-o <file>` — write the profile report (published atomically: a private
  0600 temporary file beside the target, fsync, rename) or the trace stream
  to `<file>`. `-o` names a file: an existing directory, a path ending in `/`,
  or an existing device node, FIFO, socket or symbolic link (for example
  `/dev/null` or `/dev/stdout`) is refused before the capture starts and is
  never replaced; the profile report re-checks the name before publishing.
  An existing trace file is truncated only once the capture has attached: a
  capture that fails before that leaves it as it was, and removes a file it
  had only just created; where the filesystem supports `O_TMPFILE`, a new
  trace file has no name at all until the capture has attached, so a
  failed start never leaves or removes anything at the name. That file is
  named through `/proc/self/fd`, so an observer whose `/proc` does not serve
  its own process (`nsenter -m` without `-p`) is refused before attaching.
  To keep no report file, leave out `-o`.
  `-o -` means stdout for trace (including `run --trace`), whose lines
  already stream to stdout when `-o` is omitted. Default stdout omits the
  `EVIDENCE` record (`-v` restores it); the `-o` file always carries it,
  and `-o -` keeps it on stdout.
  When stdout is a slow
  pipe, trace output that cannot be delivered within the bounded wait is
  dropped and counted as dropped bytes
  (`scheduling.sink_dropped_bytes` in the JSON evidence), which can cut
  the last stdout line; the `-o` file is always complete. Profile
  (including `run` without `--trace`) refuses `-o -` because its report
  requires a file — omit `-o` for display frames on stdout. No command
  ever creates a file
  literally named `-`. Every
  directory on the way to the file must be a real directory (no symlinks)
  owned by root, you, or the user who ran `sudo`, and not group- or
  world-writable unless it has the sticky bit (as `/tmp` does); otherwise
  `-o` is refused, naming the directory, its mode and a fix. A home
  directory created under Ubuntu's default umask (0775) needs
  `chmod g-w,o-w` first. Under `sudo`, when `SUDO_UID`/`SUDO_GID` name
  the invoking account and the output directory belongs to that user,
  newly created report, trace, event-log and diagnostics files are
  handed to that user (still private `0600`), so the report stays
  readable without `sudo cat`; pre-existing files keep their owner,
  and anywhere else the files stay root-owned as before. A second run
  reuses and truncates an invoker-owned stream file it previously
  refused. `sudo` cannot help inside a container (the host owner has
  no account there), so root runs take `--output-owner UID[:GID]`
  instead: output directories owned by UID are trusted, and newly
  created files are handed to UID:GID (GID defaults to UID), still
  private `0600`. The mode, type and symlink checks are unchanged,
  and without the flag a foreign-owned directory is refused naming
  the exact `--output-owner` fix. Before the capture, when the
  destination filesystem holds less than a rough report size class
  (1 MiB), one advisory stderr line warns the report may not fit;
  the capture still starts. After the capture, a finished report is
  never deleted before a fallback has been tried: a document-write
  failure (a full disk, a quota) saves the complete in-memory bytes
  straight to the recovery dir, and a sync, handover or rename I/O
  failure (a read-only remount, a refused `fchown`) retries the
  commit once, then saves the finished capture there. The recovery
  dir is per-user — `/var/tmp/p11scope-recovered-<euid>/`, created
  `0700` owner-only — so one user's fallback never blocks
  another's; when the base name is occupied by a foreign object (a
  planted symlink, another user's dir, a file, a permissive dir),
  the save falls back to a fresh unique sibling
  `<base>.<16 hex>` with one warning naming both, instead of
  failing. Files are `0600`
  `p11scope-<yyyymmddThhmmssZ>-<pid>.<ext>`, fsynced file and dir,
  with one stderr line naming the `-o` error and the saved path,
  and the command exits 1 because the requested `-o` does not
  exist. When the recovery save fails too, one stderr line carries
  both errors with `capture lost` and the command exits 1; the
  output layer writes nothing to stdout. A final-name security
  refusal (a FIFO, socket, symlink, device or directory at `-o`)
  instead keeps the temp beside the destination with a warning
  naming it, without a fallback. If the profile or metrics report
  cannot be written to `-o` and the recovery dir did not save it
  either (both saves failed, a security refusal kept the temp, or
  the write failed before the commit), the already-rendered JSON
  document is rescued to stdout as the last resort instead of
  being lost: one stderr line names the failed path and says the
  report follows on stdout, and the run still exits nonzero naming
  the `-o` error (and, under stdout backpressure, any shed rescue
  bytes). When the recovery dir did save the capture, there is no
  stdout rescue — the bytes are safe in the fallback, so a rescue
  would deliver twice. The rescue is one compact JSON document on
  its own line, marked inside with a top-level `delivery` object
  naming the failed path and error, so it stays machine-separable
  even when stderr is lost; see the rescued-delivery section of
  `docs/schema/observed-profile-v3.md`. Stdout carries display
  frames only for profile and metrics, never the JSON report, so the
  rescue is a new delivery, not a duplicate. A hard stdout error on
  the live frame likewise never skips the `-o` write: the file is
  still attempted and any failures combine. The `-o` file itself
  stays atomic — a failed run never leaves a partial file.
- `--output-owner UID[:GID]` — with `-o` (or, for `inventory`,
  `--event-log` or `--diagnostics`): trust output directories owned by
  UID and hand newly created files to UID:GID, still private `0600`.
  Root only, refused without a file sink and away from root. GID
  defaults to UID; neither id needs an account. This is the container
  bind-mount case: the image runs as root while the mounted directory
  belongs to the host user, so `-o /out/report.json` alone is refused
  as untrusted and `--output-owner $(id -u)` both trusts the mount and
  leaves the report readable by its owner. The explicit flag wins over
  the `sudo` handover when both apply; the mode, type and symlink
  checks are unchanged. Writing into another user's directory also
  needs the file capabilities (`DAC_OVERRIDE` to create, `CHOWN` to
  hand over, `FOWNER` for streams), which the observer keeps when `-o`
  is given — under `--cap-drop ALL` grant them explicitly (see
  [Deployment artifacts](../deploy/README.md)).
- `--max-events <n>` — trace only (including `run --trace`): end the capture
  after `<n>` call events instead of running until `--duration`, interrupt, or
  target exit. Refused with a usage error on profile, which publishes one
  aggregate document. Under `run`, an exhausted budget hands a live child
  back running and exits 0; the report carries the truncation marker.
- `--exclude-module <path-or-name>` — repeatable, for `inspect`, `run`,
  `profile`, `trace` and `inventory` in every scope: the opposite of
  `--module`. Discovery stays automatic, except that excluded files get no
  probes and use no slots. A full path (contains `/`) excludes exactly that
  file: it is resolved like `--module` (following symlinks) and matched by
  file identity (device + inode), so a different file at the same path in
  another mount namespace, container or snap is NOT excluded; a path that
  does not exist is a usage error at start. A bare name (no `/`) excludes
  every copy, in every process and namespace, whose file name or ELF soname
  (`DT_SONAME`) equals the name — for example `libp11-kit.so.0` matches
  `libp11-kit.so.0.4.8`, a snap's `.0.4.5` and Fedora's `.0.4.11`, while an
  exact file name such as `libp11-kit.so.0.4.8` matches that version only.
  Every excluded file is listed in the report (text and JSON) as "excluded
  by you" with its path, identity and the number of processes that mapped
  it, and an exclusion that matched nothing is reported as such.
  `--module X` together with an `--exclude-module` that matches X is
  refused with a named error, and so is a `--prearm-module` or `--manifest`
  attesting an excluded module. Excluded modules are a declared choice, not
  a loss: the rest of the capture can still be `exact`, and the report
  says plainly that calls into excluded files were not observed. To leave
  the proxy layer out entirely and spend its slots on the backends, pass
  `--exclude-module libp11-kit.so.0`.
- `--select-endpoint <FUNCTION>` — `profile` with `--mode metrics` and `--counter-mode`,
  and `run` with `--mode metrics` and `--counter-mode`, only: name one endpoint
  function (for example `C_Sign`) for full detail while aggregate counters continue. The name
  resolves against the live broad plan: zero matches refuse as unknown,
  two or more refuse as ambiguous (narrow providers with `--module`),
  never first-match. Only `--pid` and owned-`run` scopes resolve to one
  original; `--cgroup` and `--system` refuse by name. The name
  resolves once at start against the plan then live; a provider loaded
  after start needs `--prearm-module <provider.so>` to be selected
  (`--module` only narrows the scan). With `run` it is usually
  required, because the owned child maps its provider after the
  observer attaches. The detail
  is the function's own broad-counter cells between a selection-time
  read and the close read, in the measurement's own mode (counts,
  timestamps or latency cells). With `run` the observer starts the
  owned child before the selection-time read, so the window may start
  after the child has started and early calls can fall outside the
  detail; a child that waits for the `p11scope: capturing: ` line
  before calling has its calls from that point inside the window, but
  this covers the opening boundary only: a child still calling when a
  `--duration` window closes can tear the close read and withhold the
  detail as `broad_plan_topology` (see the torn-window note below). If
  the watched process replaces
  itself (exec) between the two reads, the slot retires, or the close
  boundary cannot be proven clean, the detail is withheld with a named
  reason; a leader exit that is the last lifecycle record ends the
  window cleanly and the detail renders the counts up to the exit.
  Loader scans left unfinished by the exit itself, and loader rejects
  the exiting process explains (a hook address that no longer maps, a
  late record bound to the ended process, a zero-state scan that never
  completed), do not void it: they are counted apart as exit-only, and
  other truncation still counts, including loader rejects the observer
  cannot tie to the exit. Those withhold the detail
  as `broad_stopping`, so a `run` child that loads and exits at once may
  still void intermittently, about 1 in 10 runs in local testing; a child
  that runs on for a few seconds after loading is unaffected. Each
  bracketing read samples the return-value table before the slot
  counters, so a call that completes between the two passes leaves a
  torn window; the close read is taken once more when it comes out
  torn, and a window still torn is withheld as `broad_plan_topology`;
  against a busy `--pid` target this can withhold most windows. With
  `run`, the window must
  tell the child's own startup exec apart from the window by kernel
  and userspace monotonic time; where the two clocks cannot be
  compared (a time namespace offset, or a kernel without the time
  namespace files) the selection refuses as
  `promotion_scope_unsupported`. A
  window with no calls still renders explicit zero rows. The selection
  attempt — resolved slot or named refusal — is recorded in the
  report's additive `selected_detail` evidence object; unrelated
  endpoints stay aggregate-only, and aggregate and detail counts are
  never summed.
- `--count-internal-calls` — `profile` and `run` (including `--mode metrics`
  and `--counter-mode`), default off: additionally count provider-internal
  calls — a probed entry of a provider calling another probed entry of the
  same provider on the same thread while the outer call is in progress
  (NSS FIPS `FC_*` wrappers calling their `C_*` implementation, NSS
  Update/Final nested inside single-shot calls, kryoptic tail-jump
  exports) — as a separate, labelled count per function. Profile and
  metrics totals never include them. The fold is unconditional — a nested
  same-provider call still counts once, at the outermost entry
  the application called. A nested length endpoint under a
  kindless outer (a `C_VerifySignature*` over a `C_Verify`
  inner) now relays the inner's approved signature-length
  scalar to the outer's pending key row, so the outer's row
  completes sized exactly once (the first nested relay source
  whose approved snapshot is accepted fills the row; later
  fills are refused). The relay adds no call count, no START
  and no END for the inner;
  only the length scalar moves. It stays fail-closed: the outer
  stays unsized, as before, when a same-slot recursive outer
  returns before the inner relays, when a tail cascade names a
  slot other than the outer's, for SCELL-kind inners (only the
  V-scalar `C_Verify`/`C_VerifyFinal` sources relay), when
  either slot links the base pair instead of the length pair,
  for a count-only inner or outer, and when the outer has no
  nested inner at all.
  Tail-wrapper recognition supports x86-64 wrapper encodings only;
  ia32 has no separate decoding model. An ia32 tail wrapper can
  stay unmarked; the counted wrapper can then remain open rather
  than completing as a continuation. The
  [observed-profile schema](schema/observed-profile-v3.md) describes
  the stuck-frame behavior.
  With the option, every displayed function table includes an `INTERNAL`
  column, even when all its values are zero. JSON gains per-row
  `internal_calls` plus `layer_totals.internal`. Without the option,
  a coverage line reports any excluded internal calls.
  Refused for `trace` (which lists application calls only) and for
  `inventory`, `inventory diff` and `inventory cbom` (entry observations
  and saved files, not application calls: an inventory edge still reports
  "at least N entries observed", counting every entry-probe firing
  including nested ones, because its entry-only probes cannot pair call
  extents; key-operation rows are separate and fold same-object nesting
  at the outer call).
- `--track-short-lived` — profile, trace, run (default off):
  extensive mode. The kernel records the exec-time executable identity (device +
  inode, no path, argv, or environment) in EXEC records, and each novel
  unmatched exit gains a bounded static-linkage hint (`gap_exe_hints`
  beside `pid_descendant_gaps`): does the dead process's executable
  name a pinned watched provider, or the PKCS#11 loader, within two
  `DT_NEEDED` steps. A hint is labelled `STATIC HINT`, never a call
  or verdict, and never moves call/attribution shares. Each novel
  unmatched exit also gains an exit-time mapping verdict
  (`gap_exit_mappings` beside `pid_descendant_gaps`): at exit the
  kernel reports the watched-provider slots it had recorded for the
  leader — `mapped` if one names a watched provider file with no
  disqualifying refusal, else `unknown` (no record, shared mm,
  refused hooks, late watch, local fault, or empty slots). The
  split is a kernel observation: never a call, caller, share, or
  conformance input, and never a negative. Multi-threaded exits
  and late watches read `unknown`, and nothing here proves a
  process did not map a watched provider.
  On `--cgroup`/`--system` captures the flag groups unmatched exits
  by linkage in the trace, profile and `--mode metrics` lanes alike;
  on exact `--pid` scope and owned `run` captures it groups the
  target's own execs instead (`target_exec_hints` beside the gap
  counts), with the gap splits absent there. Beside `--counter-mode`
  the flag is refused because extensive mode arms Detailed captures
  only, never a counter object. Privacy rows:
  `docs/privacy/allowlist-v3.md` (extensive-mode executable
  dependency hints and the 7.10b widened read/retention contract).
- `run --trace` — stream one line per completed call (trace semantics) for an
  owned command instead of aggregating a profile.
- `run --kill-on-timeout` — when `--duration` expires, terminate and reap the
  owned child, and exit 0. Without it the default is to hand a still-running
  child back and exit 0.
- `inspect --json` — print the inspection as JSON instead of the human-readable
  text table. A scan that fails soft (the target changed mid-scan) still
  prints JSON: the success schema with `scan.status` failed and the
  reason, exit 1. A target that cannot be read at all stays a hard
  error: one stderr line, empty stdout, exit 1 — including a target whose
  `/proc/<pid>/maps` is unreadable (another user's process without sudo),
  which is never reported as "0 PKCS#11 modules mapped".
- `inventory [--pid <n> | --system]` — answer "which module is used by
  whom": one snapshot pass, or a `--duration` observation window of
  rescanning passes, reporting callers (per process incarnation), modules
  (per physical object, with admission verdicts for the validated count union),
  and the caller/module edges between them with usage coverage, lifecycle, and
  explicit gaps; the native lane counts entries per edge (see
  `entries.coverage` below). Text snapshots begin with an application/module
  overview, followed by detailed retained paths, identities, states and
  coverage. The application label is the observed executable's basename,
  not a desktop or package identity. When the observer can suggest an app
  identity for an interpreter — a script, module, service unit, or snap
  name — the label appends it in brackets (`python3 [pkcs11-check]`,
  `java [app.jar]`), with the source named in `-v` and JSON
  (`app_hint: {value, source}`); otherwise an interpreter remains
  `python3`, `java`, etc. Counts and caller identity never change.
  Caller/module IDs and PID/incarnation are secondary detail;
  equal basenames remain separate rows for their existing identities.
  Under `--capture auto` or `native`, repeatable `--manifest <m.json>` inputs
  that match a provider mapped in the selected scope and pass identity/ABI
  checks join the ordinary count union before shared admission. Count admission
  grants no semantic, object or interface-selection authority. Eligible attested
  inputs separately prepare a Detailed subset. `scan` plus a manifest is an
  argument error before output files open. Subset preparation preserves broad
  physical counting; this
  preparation gate alone does not activate positive Inventory instance delivery.
  `--key-operations` (default off) opts in to per-key tracking; it requires
  `--capture auto` or `native`. `--key-sizes`
  (experimental, default off) additionally infers key sizes from operation lengths; it needs
  `--key-operations` and the full feature build (the minimal build omits length capture). On a kernel
  that refuses only the length programs, the run keeps key operations and
  records a `key sizes unavailable` gap instead. Without it,
  token-reported and creation-template sizes and inferred families are still
  shown. Without a manifest,
  the semantic lane seals only from scan-discovered tables whose publication is
  proved by standard interface linkage or by an observed live function-list
  return; tables with export-name agreement alone never qualify (for example
  SoftHSM, which publishes no standard interface, when the observer attached
  after the application fetched the list). Then the subset refuses with
  `incomplete_provider`, the summary reads `key operations: the function
  table of <path> cannot be verified without --manifest; rerun with
  --manifest` (naming the provider by its full path; with zero or
  several modules the line stays generic, `provider function tables
  ...`), and per-key rows need a rerun with `--manifest <manifest.json>`. When
  manifests were supplied but the subset still refuses, the gap and
  summary instead name checking the manifest inputs. A sealed
  scan lane carries a `semantic subset scan-derived` gap naming that provenance;
  a manifest still adds operator attestation when supplied. A build without per-key
  tracking support, or a refused tracking start, keeps the ordinary call
  capture with a finite reason instead of refusing the inventory. Attaching to an
  already-running application needs no restart: operations that start
  after attach attribute per key (a key whose type was not established
  in the observed window rows with type `unknown` until an observed
  attribute call establishes it),
  and anything that cannot be attributed is counted beside the rows.
  Callers that exit before the observer admits them semantically —
  typical for test suites that spawn one short-lived process per test —
  cannot contribute rows: calls collected before admission shed instead
  of joining, and count under `not attributed`
  (`foreign_or_unproven_caller`) plus `semantic calls unrouted` gaps.
  The terminal `callers never admitted` gap counts how many callers
  with provider edges exited without admission; callers whose
  admission was refused for cause count separately under `callers
  refused admission`, never as exited without admission. The
  companion `admitted callers with no joined calls` gap counts
  admitted callers that exited before any of their calls joined.
  `--track-short-lived`
  widens discovery matching only; it never admits callers
  semantically, so it does not recover these rows either. Prefer
  longer-lived callers when per-key rows matter; see the known
  limitations for the design boundary.
  Missing retained names read `Unknown executable` or `Unknown module`;
  an observed ` (deleted)` path marker stays on the executable label.
  Retired images say `Application executed a new image`, and exited
  callers say `Process exited`; these labels describe retained observations.
  For example, a scan of an owned fixture with
  `p11scope inventory --pid "$fixture_pid" --capture scan` can show:

  ```text
  application app-first-driver [c0 pid 4242 incarnation 0] -> module app-p1.so [m0]: Module mapped; activity not captured; coverage unknown (scan only)
  ```

  The header also carries a key-operation summary block: one header
  line plus one indented line per provider and operation category. Once
  key operations populate (opt in with `--key-operations`), it counts
  completions per operation category, e.g.

  ```text
  key operations: 3 keys on 1 provider; rev 1 populated; 1 session
    libsofthsm2.so: sign 1 completed, 0 returned errors, 2 active operations
  ```

  ("Returned errors" are calls that returned an error, never observer
  failures.) With `-v`, each provider line pairs its machine instance
  label in parentheses; rows no provider can be proved for read under
  `unknown keys` instead. Key-operation counts fold same-object
  nesting: when one probed entry calls another probed entry of the
  same provider object on the same thread, the inner execution adds
  no completion; the operation counts once at the outer entry. A
  call that starts and ends on one thread strictly inside another
  open call on the same session is classified same-thread nested
  re-entry only when that fold does not cover it: the provider
  object of a slot is unknown, nesting for it is untracked, or the
  overlap crosses provider objects. For example, strict overlap
  between a forwarding object and its backend object can still
  classify this way; different objects are not folded. The name
  describes the proven shape (one thread, strict nesting, one
  session), never the issuer — when such a pair reaches the
  key-operation model, it may come from an application signal
  handler or a provider-invoked application callback re-entering
  PKCS#11 on the same session just as well as from provider code.
  The inner call's key join is withheld and its own terminal is
  reported on the named `same_thread_nested` unknown row instead of
  `unbound` (with `-v` beside the tallies, and as the row's `reason`
  in `--json`, section version 9); the nested pair alone does not
  obstruct otherwise provable outer outputs (so when nothing else
  is unproven, the caller's later uses bind to the created key).
  Cross-thread or otherwise unprovable same-session overlap
  keeps the conservative shape: the fenced creation's outputs stay
  unknown and later uses report `unbound`. With `-v`, objects created from templates
  beyond eight slots are counted on their own line (`  template
  truncated (first 8 attributes captured) (N objects)`); `--json`
  carries the same reason on each unseen metadata field. Templates
  the probe only partly read are counted on their own `-v` line
  (`  template partly read (N objects)`); `--json` carries the same
  reason on each unseen field. Kinds seen with an unclassifiable
  value carry `template value outside approved finite set` on the
  field in `--json`. Edwards/Montgomery objects created from a fully
  read template whose curve is mismatched — or, on a complete
  template, unestablished — carry `curve unusable for key type` on
  the curve field in `--json` and are counted on their own `-v`
  line. Proved post-quantum uses are spotlighted per
  parameter set on their own line after the provider lines (for example
  `  pqc keys: ML-DSA-65 sign: 12`), with failed/active terminals
  under `-v`; `--json` carries the matching `metadata_at_use` label
  (`ml_dsa_65`) on every key row.
  Key families infer from operation mechanisms without a size flag.
  `--key-sizes` (needs `--key-operations`; off by default) infers key
  sizes from operation lengths; without it no length word is acquired
  on any path.
  The summary line then carries a parenthetical tally (for example
  `(probably RSA: 2; probably RSA 2048: 1)`); with `-v`, one row line per
  key names the inference (`  key row test-instance object 11 sign
  key (unknown): probably RSA (from mechanism); RSA 2048 (from
  signature length)`), conflicting sides pin the first two and count
  the rest, and every unknown names its reason. On wrap, unwrap and
  derive tallies the segment names the operation key the family
  types, so the operation reads as done with that key (for example
  `(probably with DES3 wrapping key: 23)` on wrap, `unwrapping key`
  on unwrap, `base key` on derive); a wrapped-material size keeps
  its own label beside the family.
  Without the flag,
  `-v` prints one hint line instead of size rows: `  sizes from
  operation lengths need --key-sizes (families, creation and
  token-reported sizes still shown)`. Wrapped-key sizes from plain
  AES-KW wrap outputs and fresh-view unwrap inputs infer through
  8191 material octets (8199 observed). On a proved wrapped-key
  row a larger observed value contributes no new size but counts
  its completion; the row reports `unsupported`
  (`outside_admission_bound`) only when it has no stronger size
  evidence, existing inferred, conflicting, or stronger unknown
  state remains, and `-v` shows `size unsupported (outside
  admission bound)` only then; on a rowless wrap or fresh-view
  unwrap it leaves no park and contributes no wrapped-size
  evidence to the subsequent row.
  Listed vendor mechanism ids publish by number in every lane: the
  key-operation tracking admits the same 53 listed vendor ids (NSS, CloudHSM,
  YubiHSM, Luna) the profile and trace mechanism tables name, so a
  vendor key-creation call such as NSS
  `CKM_NSS_ML_KEM_KEY_PAIR_GEN` reaches the key-operation tables by
  number and by name. Unlisted ids still withhold in key-operation
  tracking (their occurrences count in the evidence totals) while the
  profile and trace tables keep publishing them by number with
  counts.
  Operations the observer cannot attribute with certainty are counted
  in named `not attributed` reasons instead of ending the view. A
  linked capture whose key-operation tracking never starts reads
  `key operations: not available — per-key tracking never started, so no
  key can be named yet` (with `-v`, the machine reason follows in
  parentheses; `--json` keeps it as `object_observations.reason`).
  When per-key rows were retained but no live feed remains (a folded
  short-lived caller, for example), the section is partial instead:
  the text shows the retained rows beside a one-line coverage note
  naming why live tracking is unavailable, like the JSON section.
  Without the opt-in the line reads
  `key operations: not recorded; add --key-operations`. With the
  opt-in but a refused semantic subset (unverifiable scan tables, see
  above), it names the rerun instead: `key operations: the function
  table of <path> cannot be verified without --manifest; rerun with
  --manifest` (with zero or several modules the line stays generic,
  `provider function tables ...`); when the refusal happens on the
  manifest path, it instead reads `key operations: the function table
  of <path> cannot be verified from the supplied --manifest inputs;
  check the manifest`. When per-key tracking fails to start, the line
  names the request and the cause: `key operations: requested, but
  per-key tracking did not start (<cause>)`; when tracking needs a
  manifest it reads `key operations: requested, but per-key tracking
  needs --manifest`.
  The block shows counts per operation category from the
  `object_observations` section of the JSON report; `--json` has the
  full rows.

  `--provider-info` (standalone, off by default) additionally captures
  provider, token and mechanism facts from observed application
  `C_GetInfo`, `C_GetTokenInfo` and `C_GetMechanismInfo` calls. It
  needs `--capture auto` or `native` and the full feature build (the minimal build omits info
  capture), and refuses under `--capture scan`; it needs no other
  flag, so info appears in default inventory as well as under
  `--key-operations`, and identically with `--key-sizes` on or off.
  Observation needs the native lane: an `auto` run that stays
  scan-only acquires no facts. Output follows the observed
  content: a module renders its concise provider line and
  per-module `provider_info` record only with completed, usable
  `C_GetInfo` evidence (token or mechanism facts alone add no
  provider line), and `--json` gains the optional top-level
  `provider_observations` section only when token rows, mechanism
  rows or provider-information gaps exist; `-v` adds per-slot token and
  per-mechanism limit lines for the rows present. CBOM projects
  available manufacturer and library version onto `library`
  components, token rows onto `device` components and mechanism
  limits onto `algorithm` components (see the [CBOM
  export](cbom-export.md#provider-token-and-mechanism-info-task-7-v1-only)
  mapping); provider-information gaps have no CBOM projection. Without the flag,
  `provider_observations` stays absent and info functions remain
  plain usage endpoints. Token serials and labels, session counts,
  memory sizes and clock readings are never captured. Inventory
  needs a clean uretprobe-hazard safety assessment: on an affected
  or unproven kernel, or when the assessment cannot be completed,
  info return probes stay detached — the affected endpoints keep
  usage entries only and count the `info_return_refused_hazard`
  gap. Inventory does not accept the
  `--allow-uretprobe-on-confined-target` override. Startup failure
  of the INFO lane degrades the same way: when the INFO programs
  refuse to load or the INFO ring refuses to open, every info
  endpoint keeps its usage entry, usage capture continues, and the
  stop discloses one named `provider info` gap carrying the cause
  and the run-total downgraded endpoints. Without
  `--provider-info` the INFO programs never load and the INFO ring
  never opens.

  Post-quantum key exchange in Firefox: with a default Firefox
  (hybrid TLS on, no preference changes) visiting a
  post-quantum server, NSS vendor key creation and ML-KEM use show
  up by number and by name (counts vary by run):

  ```sh
  sudo p11scope inventory --pid "$firefox_pid" --manifest softoken.json --key-operations --key-sizes -v -o firefox-pqc.json
  ```

  ```text
  key operations: 103 keys on 1 provider; rev 58 partial; 48 sessions
    per-key tracking lost some calls; exact rows continue (reason: authority_lost)
    /opt/firefox/libsoftokn3.so: decapsulate 1 completed, 0 returned errors, 0 active operations (probably ML-KEM-768: 1) (i0)
    unknown keys: generate_key_pair 22 completed, 0 returned errors, 0 active operations (not_applicable)
    key row i0 object 16 decapsulate decapsulation_key (unknown): probably ML-KEM (from mechanism); ML-KEM-768 (from ciphertext length)
    unknown key row generate_key_pair/not_applicable: CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN terminals=15, CKM_NSS_ML_KEM_KEY_PAIR_GEN terminals=7
  ```

  `--json` carries the same rows: the decapsulate row infers
  `ml_kem`/`ml_kem_768` from the standard mechanism id plus the
  1088-octet ciphertext, while the unknown keygen row keeps both
  vendor ids by number (`3461563263` = `0xCE53437F`,
  `CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN`; `3461563264` =
  `0xCE534380`, `CKM_NSS_ML_KEM_KEY_PAIR_GEN`):

  ```json
  {"category": "decapsulate", "completed": 1, "object": 16,
   "role": "decapsulation_key", "metadata_at_use": "unknown",
   "inferred_family": {"status": "inferred", "value": "ml_kem",
                       "completions": 1},
   "inferred_size": {"status": "inferred",
    "detail": {"kind": "pqc_set", "parameter_set": "ml_kem_768",
               "evidence": "decapsulate_input", "octets": 1088},
    "completions": 1}}
  {"category": "generate_key_pair", "reason": "not_applicable",
   "unit": "operations", "completed": 22, "failed": 0,
   "cancelled": 0, "unknown": 0, "active": 0,
   "mechanisms": [{"mechanism": 3461563263, "terminals": 15},
                  {"mechanism": 3461563264, "terminals": 7}]}
  ```

  Inferred versus proven: the `probably ML-KEM` family and the
  `ML-KEM-768` parameter set are inferences, labeled as such — the
  key's type and parameter set were never established, so no proven
  `pqc keys` spotlight names this use. The mechanism ids, names
  and counts are observed facts. Limits: ML-DSA is absent because
  Firefox TLS offers no ML-DSA signature schemes today, so a
  handshake needing one dies during negotiation before any
  verification can be observed; NSS also exposes no ML-DSA
  mechanisms to observe.

  The fixture PID and IDs vary by run. Mapping alone does not prove use;
  `At least N entries observed` counts entries, a lower bound, rather than
  completed operations. Capture loss, unknown counts and no-use intervals
  remain explicit in the overview and details. A process is a caller of a
  module only when
  its maps show an executable (`x`) mapping of the module file that
  passes the identity proof; a process that maps the file only without
  `x` (a scanner reading it) is not a caller, and is no gap (see
  [known limitations](known-limitations.md#data-only-mappers-are-not-callers-copied-code-is-not-inventoried-a6)).
  `--json` prints the `p11scope/inventory/v1`
  document
  (see `docs/schema/inventory-v1.md`) instead of the text summary; `-o
  <out.json>` writes that document atomically (and refuses `-o -`: the
  report requires a file). Text output is concise by default: the main
  results, one coverage line, a `limits:` line, and the hint
  `run with -v for details`. `-v`/`--verbose` shows the full detail
  (every gap and reason, per-caller/module/edge data, budgets, timing)
  plus informational stderr notes, `--quiet` prints only the summary
  head (totals plus application/module edges) and silences scan
  progress, and `--json`, `-o`, and logs are unchanged and always
  complete.

  `--dashboard` runs the live dashboard on
  stdout when it is a terminal (scrollable edge table with
  presence/capture/activity states, coverage header, bounded log tail;
  `j`/`k` scroll, `tab` cycles summary/evidence/gaps, `q` quits, and
  `--duration` bounds the run). `d` requests Detailed capture for the
  selected caller/provider pair (it needs a fully drawn frame) and `x`
  cancels outstanding promotion work; both keys are ignored on the gaps
  page and refuse honestly (stale view, busy, unsupported scope or
  scan-only run) without disturbing the capture. At 40x10, the compact
  summary keeps an
  executable/module pair, their IDs and observation meaning visible;
  scrolling reaches later associations while totals still cover the whole
  capture. Enlarge the terminal to see the fuller state and evidence view.
  Below the useful compact size, the view asks for enlargement. On a pipe
  it degrades
  honestly to snapshots (or JSON under `--json`), never ANSI. The
  dashboard runs the same loop as the classic path (passes, native
  service ticks, witness reads, stop) and only draws inside its service
  ticks: a terminal that stops reading (a frozen SSH session, a
  suspended terminal) never delays the capture. Each frame may wait at
  most 10 ms for the terminal; what it does not take is shed and
  counted, and the next frame repaints the whole screen. When stderr
  is the terminal, its diagnostics go to the log tail while the
  dashboard owns the screen (the per-process scan progress lines are
  off) and are replayed on stderr after it, with the pass warnings and
  caller events (`p11scope: stderr while the dashboard ran (N lines,
  D older dropped):`, the newest 256 kept). A pass that admits more
  than 8 callers logs one counted `p11scope: pass N: M callers
  admitted` line instead of one line per caller, in the dashboard log
  tail and on `-v` stderr alike; the identities stay in `-v` stdout and
  the JSON. When stderr is a file or a
  pipe (`2>run.log`) it is left alone and also gets the log lines as
  they come, like the classic path (shed, counted, if it stops
  reading). The log tail notes `the terminal did not keep up: N frames
  shed so far` once frames are drawn again. On exit the screen is
  restored (waiting at most 1 s for the terminal; a restore the
  terminal did not take, e.g. after Ctrl-S then `q`, is tried once
  more for up to 5 s after final output attempts; deliberate stdout
  cancellation gives that retry zero wait budget, and a further delivered
  signal after output attempts ends the process), and stderr ends with
  `p11scope: dashboard terminal: W frames written, S shed by a terminal
  that did not keep up (C cut short, B bytes, T ms waited); screen
  restored; service ticks N, longest gap G ms (P ms across a pass)` and
  `p11scope: dashboard stderr: …` (what was replayed, mirrored,
  dropped or shed). Every closing line shares one 1 s budget (at least
  5 ms each) and is shed, counted, past it. Shed frames are display work
  only; capture facts live in the report and the event stream. `G` is
  the longest time between two consecutive service ticks with no pass
  between them (what drawing costs the loop); `P` is the longest
  stretch across a pass, which also carries the pass's own scan and
  attach work.
  `--event-log <f.jsonl>` appends the versioned JSONL
  observation-event stream (see
  `docs/schema/inventory-events-v1.md`), rotating past
  `--event-rotate-bytes` (default 1M) and retaining `--event-max-files`
  (default 5) with explicit loss accounting. The live file opens with
  `-o`'s hardening (a new file is 0600, a symlink or other non-regular
  target is refused and left as it was, the parent directory must be
  trusted) and is truncated when the stream opens; a rotation rename
  never replaces an entry planted at its target. After `started`, a returned
  event write, rotation, flush or sync error disables that writer while
  observation continues to its ordinary stop.
  `--event-log -` streams the same JSONL lines to stdout instead —
  one complete object per line, flushed per commit batch, never
  interleaved — for container runtimes (`docker logs`, Fluent Bit,
  Loki) with no file mount. The stdout stream is never rotated (the
  rotation options are refused beside `-`), `--json` and `--dashboard`
  are refused beside it as fellow stdout owners, and
  the text summary moves to stderr. The move uses stdout's own rule
  (five seconds without progress fails it with exit 1, counting
  accepted bytes), so a large summary arrives whole or fails
  explicitly. A stdout that stops reading or is
  closed never stalls capture: each commit batch waits bounded, then sheds lines
  with counters reported on stderr, in `totals`/`ended`, in the `-o`
  report's `event_output`, and the exit status, while capture continues to its normal stop. A line that
  does not parse as JSON is a shed fragment: skip it; its `seq` gap
  and `stdout_lost` account for it. Only an stdout that cannot be
  acquired at all fails fast before scanning: an unsupported fd
  type, a named FIFO with no reader, or a pipe or terminal the
  observer may not write; an anonymous pipe with no reader instead
  sheds every line and exits 1. A stdout closed at exec reads as
  `/dev/null`, so the stream is discarded and the run succeeds.
  Do not allocate a TTY (`docker run -t`, Kubernetes `tty: true`):
  stderr then joins the one stream, so the moved summary and
  diagnostics interleave with events. Without a TTY, CRI log
  collectors select `stream=stdout`.
  `--event-interval <dur>` (off by default; e.g. `10s`) adds a periodic
  `totals` snapshot of the current report counts to either sink, at most
  one per pass and never on the stop commit. For example, an observer
  beside the workload container streams live events to the log driver
  with a 30 s heartbeat and no mounted file:
  `docker run ... p11scope inventory --system --event-log - --event-interval 30s`.
  Retention of the stdout stream is set by the receiving log pipeline
  with no p11scope lifetime bound; the records and limits match the
  event file. Final event completion,
  atomic `-o` commit and stdout are attempted independently; any returned
  sink error gives exit 1 with sink-specific diagnostics. The event file
  may contain a partial line, and `ended` is never fabricated or retried.
  A readable `ended` alone does not confirm successful sync. A failed
  `-o` commit preserves the destination under the atomic-file policy;
  failed stdout may contain only a prefix. Final JSON and text stdout keep
  writing while bytes are accepted, with no total-document deadline. On
  ordinary Linux pipes/FIFOs and TTYs/PTYs, five seconds without a positive
  write fails stdout with exit 1. A reader pausing at least five seconds can
  lose the remaining suffix; a truncated JSON prefix is not a usable report.
  A signal already used to stop capture permits healthy final output; a
  later delivered SIGINT, SIGTERM or SIGHUP cancels it, including a first
  delivery after a duration/key stop starts finalization. The bounded
  diagnostic names the reason and exact local accepted/total/remaining
  bytes; a stopped stderr may shed it. Accepted bytes do not prove that a
  reader parsed them or a screen displayed them. `-o` and event completion
  remain independent and their failures remain explicit. Saved termios is
  restored before dashboard JSON, but a permanently stopped screen may
  still need `reset` after output resumes. These bounds cover eligible
  stdout backpressure waits: filesystem publication/sync, regular-file or
  arbitrary device writes already in the kernel, scheduling and unsettled
  native detach retain their separate limits.
  Entry columns read unknown
  unless a usage feed observed them, mappings are never reported as
  observed calls, and every coverage loss is an explicit gap.
  `--caller-metadata=cgroup` opts in to finite sampled caller context from
  the original retained process's cgroup membership. The default `none` opens
  no metadata files. PID, system and cgroup Inventory scopes all accept it;
  `--cgroup` still selects scope independently. Recognized Docker/containerd/
  CRI-O and Kubernetes cgroup patterns can yield canonical container IDs and
  pod UIDs, labeled as lexical hints. They do not prove orchestrator ownership.
  Anyone who can create cgroups can produce these shapes.
  Kubernetes systemd patterns include the exact `kubepods.slice` and
  `kubelet.slice/kubelet-kubepods.slice` stems, with matching QoS/pod units.
  No runtime/Kubernetes API, network, credentials, environment or command line
  is queried; complete paths and arbitrary names are never published.
  A genuine native caller-use binding after coverage starts and full-image
  proof are required; scan-only captures and unbound callers report unknown.
  The display proof never upgrades caller admission authority.
  Numeric cgroup directory identity remains unavailable without proved mount
  coordinates. Sampling targets1s within fixed budgets; a sample older than10s
  becomes stale, and failures clear current hints. Text/dashboard detail shows
  sampled-at/age and endpoint-only validity; equal endpoints do not exclude an
  intervening migration. Concise text prints one scope line per labeled caller
  with edges, e.g. `caller pkcs11-tool pid 4242: 17 entries observed, container 0123456789ab (docker, cgroup hint)`
  and `caller gated pid 7: 1 entry observed, pod 12345678 / container 0123456789ab (cgroup hint)`;
  stale rows append `, stale`, retired rows `, exited` (JSON `historical`), and a `caller context:`
  line counts labeled, unknown and pending callers with edges. At most eight
  scope lines print; sampled host rows that matched no container pattern
  (including Podman/libpod, left unrecognized) stay silent even when stale
  or historical. Verbose text and JSON show
  the full 64-hex ID. Installed two-container, synthetic-pod and host-view
  real-kind-pod qualification passed on Fedora 7.2 in v0.7.0; in-node kind
  (observer inside the node) remains open (nested-PID-namespace binding
  limitation: `--cgroup` refuses pid-namespace-mismatch and `--system` binds
  no callers, leaving witness rows unbound with pid_namespace gaps; tracked
  separately).

  `--capture auto|scan|native` selects the usage lane. `scan` reads
  `/proc` without loading usage BPF: every edge's usage coverage
  (`entries.coverage`) reads `unknown` with the reason `scan_only` (or
  `not_admitted`), never a zero as fact; the dashboard shows such counts
  as `entries ?`, such edges as `capture scan only` and `activity not
  covered` — never armed, never quiet — and the full coverage on its
  evidence page. System inventory selects its identity backend separately;
  `--identity-backend auto` may load identity BPF even with `--capture scan`.
  Use `p11scope inventory --system --capture scan --identity-backend userspace`
  for system inventory that loads no BPF.
  `native` also loads the Inventory BPF object, attaches
  every admitted provider entry, and binds each positive use to the exact
  caller image with its entry count (`counted`: a saturating lower bound
  since the pair's first record, at pass resolution) or reports it as
  module-level use by an unidentified caller; an edge whose provider
  entries were all attached and whose health stayed proven reads
  `watched_no_use` over that interval, or `uncounted` once a pair insert
  failed (absence proves nothing then). The manual-only privileged
  harness `scripts/verify-unidentified-exe-name.sh` exercises this
  naming on indexed, loop-mounted (`--tool` with `--teach`/`--linger`)
  and container (`--docker`) binaries; the campaign's permanent cell
  is the Rust privileged test. A native run states
  `observation.lane: "native"`,
  `observation.settlement: "unsettled"` (Inventory has no quiescence
  protocol, so a call in flight at stop may still be unrecorded), and
  `observation.retirement` (`closed`, or `unsettled` when the probes did
  not detach within the stop budget — that also records a gap). The stop
  waits at most 10 s for the probes before attempting final outputs; a
  detach still running then finishes after those attempts, between the
  stderr lines `p11scope: output attempts finished; detaching the remaining native
  probes …` and `p11scope: native probes detached`, and a further stop
  signal after output attempts return stops the userspace wait
  (status 128 + signal) — but only once a stop was already counted:
  a run its operator already stopped needs one more (`press Ctrl-C
  again`), while a run that ended on `--duration` counts the first
  signal and keeps the report's exit code, so stopping that wait
  takes two (`press Ctrl-C twice`); the hint names which. The kernel
  still releases the remaining probes on process exit, which may take
  as long as the detach itself, so the shell may wait too. On
  Singles the first line states the remaining wait as an upper bound
  (`… 4683 endpoints, up to about 9 minutes remaining (press Ctrl-C again to
  stop waiting; the kernel may still take this long to release the probes)`
  after a counted stop, `press Ctrl-C twice` after a `--duration` end),
  computed at 120 ms per link (the slowest measured rate, rounded up);
  the wait is host-dependent, so a fast host finishes well under the estimate.
  Every exec and process exit in scope sends a 920-byte record through
  the native lane's 2 MiB lifecycle ring (about 2,260 records). The lane
  drains it every 10 ms, also while a pass collects `/proc` on a worker
  thread, holding at most 8,192 drained records (about 7.2 MiB) until the
  pass applies; the ring is not drained while a pass applies its scan,
  attaches new provider entries, or reads usage. A record the full ring
  could not take is a loss: it is counted in `observation.lifecycle`
  (`records`, `ring_loss`, `malformed`, `failed_quanta`), recorded as the
  gap `native capture lifecycle evidence lost`, demotes every
  `watched_no_use` interval it may affect, and starts the next pass at
  once (`recovery_rescans`; never two in a row).
  With `P11SCOPE_STAGE_TIMINGS=1`, every pass line also reports the
  lifecycle ring's high-water fill so far — the maximum unconsumed
  bytes any drain saw, as bytes and share of the ring
  (`lifecycle ring high-water: 123456 B (6% of 2097152 B)`) — and the
  stop line reports the run's final maximum including the terminal
  sweep. It measures headroom, never loss; it is timings output only
  and adds no schema key.
  With `P11SCOPE_K0_DEBUG=1`, a `--select-endpoint` capture also
  prints two stderr lines at close. `k0-debug` has the selection-time
  comparable losses plus close-time truncation, exit-only total and
  per-route exit-only counts (`scan_end`, `reject`, `zero_state`),
  and comparable losses. `k0-window` has the entries and returns the
  opening reading already held, and whether the window was withheld
  as torn. Both are test scaffolding for the K0 live cells, never part
  of the JSON report.
  `--attach-backend auto|multi|singles` (default `auto`) selects how the
  native lane attaches the provider entries, by the same rules as for
  `profile` (see there for files of containers). `auto` decides
  once per run, never by the kernel version: each extend's new entries attach as
  one immutable uprobe-multi link per provider object (one file
  descriptor instead of one per entry, and a stop that closes hundreds
  of entries in well under a second on 6.12 and 7.x, against 35-95 ms
  per entry for per-offset links). General Multi host eligibility is required
  before any live backend selection; a missing host capability never falls
  through to scan, including empty plans and explicit Singles. Under `--pid` the probe must also prove that the
  kernel's uprobe-multi pid filter covers every thread of the named
  process: the links then name the target, so no other process — not one
  that later reuses the PID — traps or runs the probe, and the in-BPF PID
  guard stays as a second check; where the filter is not proven (Linux
  6.6 to 6.9.11 shipped a thread-exact filter; the probe also requires
  that a forked child process does not fire) `auto` keeps per-offset
  links bound to the target. `multi` forces uprobe-multi: where it is
  unavailable for the scope on an eligible host the native lane does not
  start, naming why — under
  `--capture native` that is an error, and under `--capture auto` (the
  default) the run continues on the scan lane with the gap `native usage
  feed unavailable: --attach-backend multi: …`. `singles` forces
  per-offset links. Under `--capture scan` the option has no effect.
  The document discloses the choice in `observation.attach`
  (`selection`, `mechanism` `uprobe-multi` or `per-offset`, `fallback`,
  `scope_filter`), and the start and stop lines name the mechanism. The
  stop's wait budget is 5 s plus 150 ms per per-offset link, or 100 ms
  per uprobe-multi link plus 10 ms per entry in it, at most 10 s. The
  lane attaches in batches across passes, so a large module's entries
  may still be deferred when a pass's receipt closes: calls through
  them in that window are never counted, and the report stays
  `PARTIAL` with the cause `native endpoint attach deferred` — one
  concise line per module naming the distinct deferred total, the pass
  count (and the per-pass peak when it differs) and whether every
  endpoint had attached by stop (otherwise how many attached, failed
  or were still deferred at stop), while `--json` keeps every per-receipt
  row plus the appended summary. Below the gaps the text names each
  library with such entries: `calls of NAME were not counted: its hooks
  were not set before the capture ended`, or for how many of them.
  Libraries named with `--manifest` or `--prearm-module` get their hooks
  first, those of a `--manifest` before the first scan. Only a manifest
  that names its library as `/proc/PID/root/...` waits for the first scan,
  which proves that the process is in scope. Activation-only deferrals, which no
  pass receipt ever measured, summarize as `deferred at stop` instead,
  with no pass count or peak. Endpoints that failed to attach
  keep their own `native endpoint attach failed` gap. A stop
  (or a second one) that lands during a Multi attach extend waits for
  that extend first, up to 4 s plus one in-flight group attach.
  `native`
  without the privileges, kernel support or BTF it needs is an error
  (exit 1) naming why; `auto` (the default) runs `native` when it can
  start and, for `--pid`, otherwise falls back to `scan` with the gap
  `native usage feed unavailable` (`--system` and `--cgroup` fail the
  run with the refusal instead, except on hosts where `uprobe_multi` is
  unavailable, where they also fall back to `scan` with the same gap and
  the reason names the unavailable call counts). Under the interactive
  `--dashboard` the native lane
  runs exactly as on the classic path; the dashboard gives the terminal
  back before the native stop, so its stderr notices are readable.
  Ctrl-C, SIGTERM or SIGHUP end a classic or dashboard run cleanly: the
  stream's `ended`, the `-o` document and stdout are still attempted
  independently, with returned sink failures reported as exit 1. A stop
  during the first scan reports the programs looked at so far, without
  hooks, and the gap `scan stopped` says how many were not looked at. An
  inherited SIGHUP ignore (`nohup p11scope inventory ...`) is
  preserved, so the run keeps going after logout. Admission
  verdicts come only from the run's attach set; an object it did not
  judge reads `unresolved`, never `admitted`. `--max-gaps <n>` sets the retained gap history bound
  (1..=65536; 8192 when absent); gaps past the bound count in
  `gaps_suppressed`, never silently. Inventory-only `--max-endpoints <n>`
  selects the capture-lifetime physical endpoint budget (1–131072;
  `inventory --system` on hosts with uprobe_multi defaults to 32,768),
  before output files or native maps are opened. The same
  limit applies to scan, native and auto fallback, including the dashboard.
  IDs are append-only: unloading a provider does not refund capacity, and
  whole-module growth that does not fit is refused while retained endpoints
  and historical observations remain. The JSON row `budgets.inventory_endpoints`
  reports this physical limit; `budgets.endpoints` is the separate summed
  per-module census limit. Pair and discovery-work limits stay independent.
  The 131,072 ceiling rests on attach/detach and per-endpoint memory
  measurements on uprobe_multi hosts (the only hosts where live capture
  runs); the freeze campaign confirms the system-scale cells at the
  new budget, and never ships below 8,192; see
  [known limitations](known-limitations.md).
  A target no scan inventoried is a
  hard error (one stderr line, exit 1), never an empty-success report.
- `--allow-uretprobe-on-confined-target` — accept the uretprobe hazard on a
  target that confines syscalls instead of refusing to attach. The default
  refusal is deliberate: on affected kernels a uretprobe on a confined target
  can kill it. An unproven kernel (the self-probe could not reach a verdict)
  refuses the same way wherever the target cannot be shown unconfined —
  unreadable targets, `--cgroup`/`--system` scopes, and `run` children,
  which may confine themselves after attach. A self-probe the kernel refused
  for lack of privilege is not a hazard verdict: it is reported as missing
  privilege (root, or CAP_SYS_ADMIN, CAP_BPF and CAP_PERFMON), and the
  override does not apply to it. See `p11scope doctor` and
  `src/uretprobe_hazard.rs`. When the override is taken, the flag plus the
  hazard reason is recorded in report evidence (`evidence.uretprobe_override`),
  not just on stderr.
- `--version` — print the observer version line
  (`p11scope <semver> (<flavor>)`: `full`, or what a limited build
  cannot do), a copyright line and a license line, and exit 0. Scripts
  must parse only the `p11scope <semver>` prefix; the parenthesized
  flavor is part of the line.
  Takes no scope or subcommand; anything after it is a usage error.
  `p11scope-discover --version` prints only the helper's version line
  (`p11scope-discover <semver>`, the same release version) and exits 0;
  anything after it is a usage error, like the observer's.
- `--attach-backend auto|multi|singles` — the static probe backend. The
  decision comes from a functional probe, never from the kernel version.
  - `auto` (the default) uses one multi-uprobe link per attach group, with safe scoped per-offset fallback on an
    eligible host. It also falls back to
    per-offset links if the kernel then refuses multi.
  - Under `--pid`, `auto` uses multi only where the probe also proves that the
    kernel's uprobe-multi pid filter covers every thread of the named process
    and no other process. The links then name the target, so no other process
    that maps the provider (including a later one that reuses the PID) gets a
    breakpoint. The in-BPF PID guard stays as a second check. Where the filter
    is not proven, `--pid` uses per-offset links bound to the target and never
    a process-wide link.
  - `multi` forces multi. It needs a capable host and attachment scope
    (including working backports), and under `--pid` it also needs a
    proven pid filter; without one it is refused.
  - `singles` forces per-offset links after general host admission.
  - Files of containers on Linux 6.6 to 6.11 and RHEL 9: these kernels can crash
    when a uprobe-multi link on an overlay file system is removed
    ([KI-67](known-limitations.md#ki-67)). p11scope finds out whether the kernel
    has this fault, from the kernel's own type information, and then sets such
    hooks through the file in the layer below the overlay. That is the same file
    for the kernel, and as fast. Where the layer is not found, `auto` uses
    per-offset links, except with `--system`. With `--system`, with `multi`, and
    for libraries that are found later, only such a file gets no hooks, and the
    report names it.

  Dynamic loader and export probes always use per-offset links. Each profile
  report discloses the backend that owned each link
  (`evidence.attach_mechanisms`). It also discloses the selection, why `auto`
  fell back, and under `--pid` the kernel-side scope filter
  (`evidence.attach_backend`). A fallback is also printed on stderr, as
  `p11scope: attach backend: per-offset links (<reason>)`, before the
  `p11scope: capturing:` line.
- Trace event cap — `trace` (including `run --trace`) without `--max-events`
  still stops at 10,000,000 events: the cap is a default, not unbounded
  streaming, and the no-duration notice says so. The `TRUNCATED` line cites
  the effective cap and names `--max-events` only when the operator passed it.
  A truncated trace is always `PARTIAL` (observation cause `trace_truncated`),
  even when its stop drain was proven.
- `--identity-backend auto|userspace|kernel` — the system sweep identity
  proof backend for `inventory --system` only (D3d). `auto` (the default)
  defers any identity load until the first nonempty proof plan, then uses
  kernel proof when eligible; `userspace` never loads identity BPF;
  `kernel` validates numbering/BTF, strict load and functional probe
  before capture starts, or refuses with
  `--identity-backend kernel: kernel identity is unavailable: <reason>`
  (exit 1, before any capture output is created). An explicit value under
  `--pid` is a usage error, and the same holds under `--cgroup`; the implicit
  default there loads nothing and emits no `observation.identity` field. The document
  discloses the choice in `observation.identity` (`backend`
  `userspace` or `kernel`, plus a finite `fallback` reason or null).

### Environment (`P11SCOPE_*`)

Every `P11SCOPE_*` switch that can change capture behavior, with its effect
and default. Capture evidence records the active value of the capture-visible
ones (`evidence.p11scope_env`), so a report always says which switches were
live; absent means the narrow default in every row. `--help` lists the three
capture-visible switches; the build/lane inputs below take documented
arguments instead of environment wherever a script is invoked by hand.

- `P11SCOPE_BROAD_ADMIT` — experiment-only broad provider admission for the
  observer. Exactly `1` enables it; anything else (including unset) keeps the
  narrow default. Capture-visible.
- `P11SCOPE_LOADER_ENV_SANITIZED` — `p11scope-discover` loader-environment
  marker. The helper sets it for the provider it executes; a forged value in
  the incoming environment is rejected, never trusted. Capture-visible.
- `P11SCOPE_DISABLE_FILE_LEARNING` — disables kernel file-open learning
  under `--system` (the fanotify drain that catches later runs of
  one-shot tools). Exactly `1` disables it; anything else (including
  unset) keeps learning on. A disabled capture keeps ordinary discovery
  and files the named disabled-learning gap. Capture-visible.
- `P11SCOPE_IMAGE` — observer-image marker, set to `1` by both
  observer Dockerfiles (never by hand): inside the image `p11scope
  doctor` names `docker run` capability flags instead of `setcap`.
  Read-only guidance input, never a capture switch; not
  capture-visible.
- `P11SCOPE_PRODUCT_BUILD_MODE` — build lane selector for `scripts/`: `ordinary`
  (default) builds with the ambient toolchain, `prepared` builds with the
  pinned prepared-dependency toolchain. Affects builds, never a capture.
- `P11SCOPE_PREPARED_STABLE_CARGO`, `P11SCOPE_PREPARED_STABLE_RUSTC`,
  `P11SCOPE_PREPARED_BPF_CARGO`, `P11SCOPE_PREPARED_BPF_RUSTC`,
  `P11SCOPE_PREPARED_PYTHON`, `P11SCOPE_PREPARED_RUSTUP` — pinned tool paths
  selected by `scripts/prepared-dependency-tools.sh` for prepared builds and
  dependency verification. Build-only.
- `P11SCOPE_K8S_CLUSTER`, `P11SCOPE_K8S_OBSERVER_BIN`, `P11SCOPE_K8S_TOOLCHAIN`,
  `P11SCOPE_K8S_WORK`, `P11SCOPE_K8S_LOCK`, `P11SCOPE_K8S_NODE_IMAGE` —
  `scripts/kind-e2e.sh` inputs: the kind cluster name (refused if it already
  exists; default a unique `p11scope-e2e-<time>-<pid>`), a prebuilt static
  observer to package instead of building one, the cargo toolchain for that
  build (default `.release-rust-version`; it needs the
  `x86_64-unknown-linux-musl` target), the evidence directory (must not
  exist), a lock file that serializes each docker/kind/capture step with
  other privileged work on the host, and the kind node image. Lane-only.
- `P11SCOPE_OBSERVER`, `P11SCOPE_CGROUP_ROOT` — `scripts/k8s-profile-entry.sh`
  (and `P11SCOPE_OBSERVER` also `scripts/attach-pod.sh`): the observer binary
  to exec (default `/usr/local/bin/p11scope` in the image) and the node cgroup
  v2 mount the pod cgroup is resolved under (default `/sys/fs/cgroup`).
- `P11SCOPE_PKCS11_MODULE` — provider under test for lanes that take one as
  input (notably the capability-tier lane). Lane-only.
- `P11SCOPE_MEASURE_SEED`, `P11SCOPE_CANARY_TARGET_BITS`,
  `P11SCOPE_LANE_EVIDENCE_DIR`, `P11SCOPE_RECEIPT_WORK` — measurement and
  receipt-lane inputs: harness seed, canary word size, and evidence/work
  directories. Lane-only.
- `P11SCOPE_ORACLE_SOURCE_ONLY`, `P11SCOPE_IA32_SOURCE_ONLY`,
  `P11SCOPE_IA32_COMPAT_EVIDENCE` — oracle lane inputs selecting source-only
  checking and ia32-compat evidence paths. Lane-only.

Not operator switches (deliberately undocumented above): C header guards
(`P11SCOPE_*_H`), compile-time size selectors (`P11SCOPE_SMALL_*`), test-only
re-exec markers (`P11SCOPE_*_CHILD`, `P11SCOPE_FIXTURE_*`,
`P11SCOPE_ROOT_RUNTIME_STAGE`), fixture stderr markers (`P11SCOPE_LAZY`), and
internal lane plumbing (`P11SCOPE_LANE13_*`, `P11SCOPE_RECEIPT_*`,
`P11SCOPE_HOLD`, `P11SCOPE_FREEZE`, `P11SCOPE_DISCOVER`, `P11SCOPE_OBSERVER`,
`P11SCOPE_BIN`, `P11SCOPE_STATIC`, `P11SCOPE_DEFAULT`, `P11SCOPE_FEATURE`,
`P11SCOPE_POINTERS`, `P11SCOPE_PROGRAM_HEADERS`, `P11SCOPE_EXPORT_TABLES`,
`P11SCOPE_HASH`, `P11SCOPE_DRIVER_NEEDED`). If a new `P11SCOPE_*` name starts
changing capture behavior, it joins the table above and the `--help` list.

### Exit codes

- `0` — success. `--help` also exits 0. `run` exits 0 when its child exits 0,
  when a still-running child is handed back (an expired `--duration`
  without `--kill-on-timeout` whose pause cleanup succeeded, or an
  exhausted `--max-events` budget),
  or when a requested `--kill-on-timeout` kill reaped a live child by the
  observer's signal at timeout. A voluntary exit keeps its own status,
  however high its code, as does a death before the observer's signal.
- `1` — a runtime failure: one line on stderr, never a panic. `run` reports
  the child's nonzero exit code instead, except when the capture itself
  failed and the live child was handed back (for example a closed stdout
  with no `-o`), or an expired `--duration` whose pause cleanup failed:
  that run exits 1 and stderr names the error and the surviving PID.
  `doctor` exits 1 when any requested
  lane reports failure (`--extra-strict` refuses on any warning or failure
  in any assessed lane instead); `inspect --pid` exits 1 when the target
  cannot be read, while `inspect --system` renders a partial catalog
  (exit 0) unless the `/proc` listing itself fails.
- `2` — a CLI usage error (unknown flag, missing value, mutually exclusive
  options, removed subcommand).
- `130` — a second Ctrl-C or SIGTERM abandoned observer cleanup, so `run`, `profile`,
  `metrics` and `trace` exit without finishing it. `inventory` instead
  exits `128+signal` on a further stop signal during the detach wait.

## Inventory diagnostics

In release builds, `inventory --diagnostics <f.jsonl>` requests a
separate JSONL file explaining native count reads, ownership changes, allocations
and withheld growth. Use `--capture native` or `auto`; explicit `scan` is refused. If `auto`
falls back to scanning, the file reports `native_unavailable` without inventing
native decisions.

```sh
p11scope inventory --system --capture native --duration 30s \
  --diagnostics inventory-debug.jsonl --diagnostics-pid 4242 -o inventory.json
```

4242 is an example PID. Optional `--diagnostics-pid <n>` selects that numeric
PID's admitted process incarnations without changing capture scope, admission
or attribution. Global health and lifecycle-loss records remain included;
records whose PID is unknown may be filtered out, with counters. The filter
requires a diagnostics destination and a positive PID. Diagnostics also work
with `inventory --pid` and `--dashboard`.

The file contains recent history, rather than a replay of the whole capture:
two rolling buffers retain up to 24,576 ordinary records and 8,192 transition,
exceptional-decision and health records. Older records can be evicted; the footer
reports retained spans, eviction, filtering, omission, capture outcome and
settlement independently. Missing predecessors make `history_complete` false.
A complete file can contain incomplete history, and neither establishes exact
whole-workload counts. Sequences and opaque decision/read identifiers belong
to this capture; timestamps use its monotonic clock. Application/module labels
come from retained inventory identities, with unknown names left explicit.

The recorder storage and export-index budget is 16 MiB, with at most 32,768
data records, 1,800 bytes per data line and a 64 MiB file limit. Fixed diagnostic
metadata in the inventory coordinator is separate: at the default inventory
limits it can add up to 11 MiB on x86-64, including when recording is disabled.
These payload budgets exclude allocator overhead and are not process RSS limits.
Diagnostic omissions do not become BPF loss or change public coverage. The
[diagnostics schema](schema/inventory-diagnostics-v1.md) defines the fields,
limits and privacy projection; diagnostics capture no arguments, PINs,
payloads or additional target memory.

Use a separate regular file: publication is atomic and private (0600).
Stdout (`-`), pipes, devices, symlinks and aliases of `-o` or the event-log
file/rotation namespace are refused. Export happens after capture stops and
the primary report is attempted, including normal duration, signal and dashboard
quit paths; available records are also attempted on ordinary capture errors.
There is no periodic persistence, so abrupt kill or panic need not produce a
file or footer. Regular-file writes and sync can block in the kernel; export
has no hard wall-clock deadline. A second signal cancels export between records.

Checking an existing destination for hardlinks to event-log rotations examines
at most 4,096 directory entries. If that check cannot finish, diagnostics are
disabled with a warning; capture can continue. Keeping event logs in a dedicated
directory avoids spending this limit on unrelated files.

Diagnostics-only setup failures warn and let capture continue. Delivery is
attempted independently of other final sinks; a diagnostic write, serialization
or publication failure preserves an existing destination and is reported by
name. Requested diagnostic delivery failure gives exit 1 after normal report
attempts; an existing capture failure keeps precedence. Ring eviction and
filtering alone do not fail capture. A normal stderr/dashboard-log summary
names the destination, records retained, older records evicted and settlement.

`P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY=1` (exactly `1`; unset records
nothing) enables a diagnostic-only per-call settlement measurement on
inventory runs: each applied call's delay from its record ENTRY
timestamp to registry application is histogrammed in 1 ms buckets to
10 s, and the cumulative `p11scope: settlement latency:` line (samples,
p50/p99/max, overflow, unknown timestamps) prints beside the stop line.
ENTRY precedes END by the call's own microseconds, so the line
overstates END-based settlement by that negligible amount; percentiles
are exact to 1 ms. Counts only, never a contract. A clean stop prints
the line once. When calls are still applied after the stop counts are
disclosed (a lane held for exit applies its last commit then), a
second, cumulative line follows; the last `settlement latency` line is
the final one. The throughput harness passes it through sudo with
`SETTLEMENT_LAT=1`.

## Offline inventory comparison

`inventory diff` compares saved [inventory v1](schema/inventory-v1.md)
snapshots as an ordinary user. It performs no live process lookup, loads no
provider, and requires no capture privileges. It accepts neither profile
reports nor inventory-event JSONL. It reads only reports of the current
format: reports of older p11scope versions are not read.

```bash
p11scope inventory diff before.json after.json
p11scope inventory diff before.json after.json --json
p11scope inventory diff before.json after.json -o comparison.json
# Options precede -- when the input names begin with a dash.
p11scope inventory diff --json -- -before.json -after.json
```

Default stdout is the concise comparison summary: counts, the top changed
applications, and caveats. `-v`/`--verbose` shows the full readable report,
with application names, full recorded paths, module content digests, and
separate before/after evidence; `--quiet` omits the detail hint. `--json`
emits one `p11scope/inventory-diff/v1` document plus newline. `-o` atomically
saves that
JSON regardless of stdout mode, before writing stdout. Output aliases of
either input, including hardlinks and symlinks, are refused; the existing
trusted-directory/final-name protections apply. The final check and rename
are not a lock against replacement by a writer in that trusted directory.
Stdin (`-`) and `-o -` are unsupported; use `--json` for JSON stdout and
prefix a dash-leading output name with `./`.

For an illustrative application upgrade, suppose `/opt/service/bin/worker`
has an edge to `/opt/vendor/lib/pkcs11.so` with digest A before and digest B
after. A and B here stand for different valid 64-digit SHA-256 values, not
literal input values. With `-v`, the report names one changed application
group, two content-presence rows, and different module content observed at
that path.
If counts are 128 before and 24 after, they remain separate window
observations; no -104 delta or throughput change is inferred. Equal digests
mean equal module bytes, while different inodes remain separate physical
records in each snapshot. Exact executable paths group application
observations; equal basenames at different paths remain separate groups.

Read coverage alongside those observations: witnessed use may have no entry
count; watched no-use applies only to its recorded coverage; absent, unknown,
lossy, saturated, and in-flight evidence remain explicit. A missing module
digest or executable path remains unresolved. Each side's scope completeness
is unknown even with no gaps. Host/boot, process and physical continuity
remain unknown. Not observed after does not prove removal. An unchanged
supported projection does not prove equal instance populations or detailed
semantics: instance and detailed semantic changes are not compared.

Differences and unknown evidence exit 0; input, schema or output failures
exit 1; usage errors exit 2. A broken stdout pipe exits 0 after any requested
file succeeds. Another stdout error can exit 1 after that file was published.
Malformed inputs and exceeded limits fail without a partial successful parse.
Per input, limits are 128 MiB actually read, 250,000 combined caller/module/
edge/gap rows, 16,384 decoded UTF-8 bytes per string or key, nesting depth 64,
and 8,000,000 JSON values plus object keys. All apply together. Legacy
additive omissions retain unknown states; unknown additive data is bounded
and ignored rather than copied through. Unknown clock units retain raw values.
See the [diff schema](schema/inventory-diff-v1.md) for exact fields,
side-local evidence references, population multiplicity and interpretation.

## Offline CBOM export

`inventory cbom` converts one saved [inventory v1](schema/inventory-v1.md)
or observed-profile report into a CycloneDX 1.6 cryptographic bill of
materials as an ordinary user. It performs no live process lookup, loads
no provider, and requires no capture privileges. It accepts neither
inventory-event JSONL nor diff reports.

```bash
p11scope inventory cbom inventory.json -o out.cdx.json
p11scope inventory cbom inventory.json --json
p11scope inventory cbom profile.json -o out.cdx.json
# Options precede -- when the input name begins with a dash.
p11scope inventory cbom --json -- -inventory.json
```

Default stdout is the concise conversion summary: component counts, the
observed applications and providers, unknowns, and coverage. `-v`/`--verbose`
lists every component with its cryptographic properties; `--quiet` prints
only the summary head. `--json` emits one CycloneDX 1.6 JSON document plus
newline. `-o` atomically saves that JSON regardless of stdout mode, before
writing stdout. Output aliases of the input, including hardlinks and
symlinks, are refused; the existing trusted-directory/final-name
protections apply. The final check and rename are not a lock against
replacement by a writer in that trusted directory. Stdin (`-`) and `-o -`
are unsupported; use `--json` for JSON stdout and prefix a dash-leading
output name with `./`.

Applications map to `application` components, provider modules to
`library` components (with their SHA-256 digest when the input carries a
valid one), observed mechanisms to `cryptographic-asset` algorithm
components, and observed key objects to `related-crypto-material`
components. Only fields already present in the saved file are converted:
mechanism properties come from the registered name and the observed
operation categories alone, and key components carry type, size class
and curve only from established metadata. Key values, CKA labels/IDs,
PINs, states and dates are never emitted. Unknowns stay explicit:
unregistered mechanism ids, unnamed primitives, keys without established
size, callers without an executable path, and — for profile inputs, which
publish no caller, usage-edge or key linkage — the missing linkage are
counted in the document and named in text.
A damaged file is refused and nothing of it is converted, by the same
reader that `inventory diff` uses. See the [CBOM design
note](cbom-export.md) for the exact mapping.

Unknown evidence exits 0; input, schema or output failures exit 1;
usage errors exit 2. A broken stdout pipe exits 0 after any requested
file succeeds. Another stdout error can exit 1 after that file was
published. Malformed inputs and exceeded limits fail without a partial
successful parse. Input limits are exactly the diff reader's: 128 MiB
actually read, 250,000 combined rows, 16,384 decoded UTF-8 bytes per
string or key, nesting depth 64, and 8,000,000 JSON values plus object
keys. All apply together. Unknown additive data is bounded and
ignored rather than copied through.

## Privileges, per environment

Root UID is not an unconditional requirement: the observer can run under an
ordinary UID with file capabilities. The capture permissions have separate
roles, and the exact set depends on the target, attach backend and host policy:

| Capability | Capture operation |
| --- | --- |
| `CAP_BPF` + `CAP_PERFMON` | Load BPF and attach probes where host policy permits this narrower set. |
| `CAP_SYS_PTRACE` | Read a target's memory when ptrace/Yama or cross-UID checks require it. |
| `CAP_DAC_READ_SEARCH` | Open provider files or traverse target paths otherwise unreadable to the observer. |
| `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` | Follow target `map_files` for Inventory's past-scan-cap identity proof. |
| `CAP_LEASE` | Optional: take the probes out of a library file before a program writes into it. It is the only right that the threads keep that guard the files. Without it they leave about a second after the write ([KI-60](known-limitations.md#ki-60)). |
| `CAP_SYS_ADMIN` | The `--attach-backend singles` fallback on restrictive `perf_event_paranoid >= 3` hosts (per-probe `perf_event` uprobes); owned `run` keeps it when held and never sheds it (a setcap `run` needs none); and the DaemonSet-style fallback where the narrow BPF/perf/map_files grants are absent. The default non-owned uprobe-multi lane sheds it after setup. Also covers the BPF/perf checks. |

This is a conditional roles list, not one portable minimum or a reason to grant
all listed capabilities. Offline processing needs no BPF privileges. Capabilities
only inside a child user namespace do not satisfy host BPF/perf checks; seccomp,
LSM and lockdown policy can still refuse a privileged observer. Run
`p11scope doctor --pid <pid>` as the intended observer identity against the actual
target. The measured matrices and command-specific limitations follow below.

On Ubuntu and other AppArmor hosts, a container observer needs one
more flag: Docker confines every container with `docker-default`,
which blocks reading other processes, so without the flag the run
sees almost nothing. The [demos front page](demo/README.md)
shows the one-flag fix, the hardened profile alternative, and how to
confirm the denials.

`doctor` reports one finite availability tier for the requested host and
target. The tier is preflight evidence, not capture authority or a completeness
promise. With no `--pid`, target readability is explicitly `unassessed`.
`doctor --extra-strict` is the qualification gate: it refuses (exit 1, with
an `extra-strict refusal:` line naming every violating row) when any assessed
lane warns or fails, and states `extra-strict: no qualification violations`
when the host is fully clean. Five rows are limits of this build, the same
on every host, and when they warn with their by-design values they are listed
on an `extra-strict: not counted` line instead of refusing: the two `loader
timing` rows (`unproven`/`none`: the loader timing catalog is empty), `run
initial-set capture: none` (an owned `run` cannot prove it captured its
child's initial provider set, so its reports stay `PARTIAL`; `run` itself
works, and the verdict line says so), `object-attribute capture: not enabled
in this P0 build` (P0 builds only; FULL builds read `ok`), and `journal pair
preflight: unavailable-in-build` (builds that omit the production journal
object only; other `unavailable` reasons still refuse). A
`kernel.yama.ptrace_scope` restriction is `ok` when doctor holds the
capability that lifts it (`CAP_SYS_PTRACE` for Yama 1-2), as under `sudo`.
A `kernel.perf_event_paranoid` value below 3 is `ok`: it does not limit
uprobe attach for `CAP_PERFMON`. At 3 or above (the Debian/Ubuntu level
that refuses every `perf_event_open` to a process without
`CAP_SYS_ADMIN`; `CAP_PERFMON` does not lift it) the row warns without
`CAP_SYS_ADMIN` on every kernel, but the warning is scoped: the
self-probe, the live-discovery loader/export probes and the static set
all attach through uprobe-multi links, which paranoid does not gate.
Only an explicit `--attach-backend singles` fallback still opens
per-probe `perf_event` uprobes and needs `CAP_SYS_ADMIN` there. The
`PID namespace` row is described under [PID namespaces](#pid-namespaces).

The `journal pair preflight` row preflights this build's production journal
object: it reads `available` only when both journal roots are present and the
object flavor is clean, and warns otherwise. `unavailable-in-build` is the
expected reading on builds that omit the production journal object, and
`--extra-strict` lists exactly that value without counting it. The row loads
nothing, seals nothing, and never enables linked mode.

| Tier | Proven prefix | Meaning and loss |
| --- | --- | --- |
| T0 offline | host load/link preflight failed | Offline helper, inspect, and report work only; no live-call evidence. |
| T1 host attach | eligible host, real embedded BPF object/maps/program load, and an actual self-uprobe link | Host load/link preflight passed; target readability failed or is unassessed, and workload event delivery is unmeasured. |
| T2 target readable | T1 plus one stable target generation, readable `maps`, `mem`, and `root`, and exact executable/provider identity opens through that root | The target can be planned; lifecycle changes may be missed, so an attempted capture can be `PARTIAL`. |
| T3 lifecycle | T2 plus successful real exec and exit lifecycle links | Lifecycle links preflighted; a requested scope-specific lane is unavailable or degraded. Event delivery remains unmeasured. |
| T4 current full | T3 plus every requested scope operation, including filter publication, cgroup access, and process-creation tracing when required | Requested load/link and scope operations preflighted; workload delivery, leased or hardened authority and `COMPLETE` coverage are not established. |

The doctor runs the real embedded BPF object/map/program inventory and drops a
temporary session after preflighting exec/exit lifecycle links and every
requested PID/cgroup scope. T3/T4 come only from those observed operations;
they are never inferred from uid, seccomp mode, sysctls, or capabilities.
On a kernel that itself lacks `uprobe_multi` (the probe row fails with a known
pre-Multi shape, for example Linux 6.1 refusing the scratch self-link), live
capture refuses before loading any capture program, so doctor skips those
loads: `BPF map create`, `uprobe attach (self)`,
`uretprobe vs seccomp`, `host program preflight`, `inventory program preflight`,
`lifecycle preflight` and a requested `scope preflight` read `n/a` with
`skipped: this check loads capture programs, which need uprobe-multi`,
and the verdict stays `capture unavailable`. The version hint lives in
the `Next:` step, which only a proven pre-Multi host prints.
A permission or policy refusal of the probe, a resource error, or an `ENOSYS`
answer (possibly a seccomp mask) still runs them, so their rows name the cause.
`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`,
`CAP_PERFMON`, `CAP_BPF`, and `CAP_CHECKPOINT_RESTORE` are diagnostic rows
for the tier. One inventory proof does depend on them: `inventory --system`
attributes a caller past `--max-scan-pids` by its maps only after proving
each executable mapped range with `/proc/<pid>/map_files`. Following `map_files` needs
`CAP_SYS_ADMIN` or `CAP_CHECKPOINT_RESTORE`; without either, those past-cap
callers are counted as `map_files_unavailable` losses and discovery stays
incomplete rather than guessed.
There is no `CAP_SYS_RESOURCE` or `RLIMIT_MEMLOCK` requirement claim.

Ring memory: BPF ring buffers are locked kernel memory, charged to the
capturing process's memory cgroup. An `inventory` capture holds an 8 MiB
lifecycle ring. A capture whose Joint key-operations lane is active loads a
32 MiB EVENTS ring, the same size as the default every per-call capture
keeps (`--mode metrics` keeps 4 MiB); `--ring-bytes` still names an explicit size. While a pass collects
or the semantic lane starts, the lifecycle lane may also hold up to 32,768
drained records in user memory (about 29 MiB, allocated only as records
arrive) plus up to 65,536 empty batch shells (about 6.6 MiB).

The attach backend is probe-decided after the host passes the Multi load and
self-link eligibility gate. On such a host, `auto` selects Multi when its
scope requirements pass, including process-wide PID filtering for PID scopes.
If that PID filter is unavailable, `auto` can use safe target-bound Singles;
a safe scoped startup retry can also select per-probe `perf_event` uprobes
(`src/attach/way.rs`). The rows `host program preflight`, `inventory program
preflight` and `scope preflight` set a capture up in the way that `auto` takes
for the given options and name it: `uprobe-multi hooks` or `per-offset hooks`. Other required permissions and
scope features still apply. A host that fails Multi eligibility exits nonzero
with a one-line refusal naming the cause. Both historical matrices below were measured by
`scripts/matrix/verify-fork-scope.sh` against a same-UID non-descendant
with SoftHSM2 already mapped, at `kernel.perf_event_paranoid=4`,
`kernel.yama.ptrace_scope=1`.

Uprobe-multi path, measured 2026-09-27 on kernel
7.0.0-31-generic:

| Effective capability set | Discovery input | Scan result | Uprobe result |
| --- | --- | --- | --- |
| none | memory scan | unavailable: `ptrace`; capture exits 1 at BPF map creation | not reached |
| `CAP_BPF` + `CAP_PERFMON` | manifest | unavailable: `ptrace` | 136/136 probes |
| `CAP_SYS_ADMIN` | manifest | unavailable: `ptrace` | 136/136 probes |
| `CAP_SYS_ADMIN` | memory scan | unavailable: `ptrace` | 0 probes planned/attached |
| `CAP_SYS_ADMIN` + `CAP_SYS_PTRACE` | memory scan | available | 136/136 probes |

Per-probe path, measured 2026-08-17 on kernel
7.0.0-28-generic. These rows are Task 14 artifact evidence; Task 15 ran
no new privileged experiment.

| Effective capability set | Discovery input | Scan result | Uprobe result |
| --- | --- | --- | --- |
| none | memory scan | unavailable: `ptrace`; capture exits 1 at BPF map creation | not reached |
| `CAP_BPF` + `CAP_PERFMON` | manifest | unavailable: `ptrace` | 0/136 probes |
| `CAP_SYS_ADMIN` | manifest | unavailable: `ptrace` | 136/136 probes |
| `CAP_SYS_ADMIN` | memory scan | unavailable: `ptrace` | 0 probes planned/attached |
| `CAP_SYS_ADMIN` + `CAP_SYS_PTRACE` | memory scan | available | 136/136 probes |

The `CAP_BPF` + `CAP_PERFMON` multi row is the static probes of an
unconfined `--pid` target only: those two alone never suffice for a full
capture. The DR-K8S-3 matrix below is historical: measured 2026-10-03 on
7.0.0-34-generic at paranoid 4, before the self-probe and the
live-discovery probes moved to uprobe-multi links. Then, an observer
running as root with exactly
`CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH`, as a Kubernetes
DaemonSet without `CAP_SYS_ADMIN` would, saw:

| Command | Result (2026-10-03, pre-multi-discovery) |
| --- | --- |
| `profile --pid` (unconfined SoftHSM2 target, memory scan) | 136/136 probes via uprobe-multi, exact 6 x 100 counts, but `PARTIAL`: live discovery unavailable (`skipped: discovery unavailable`, `loader_discovery.strategies.unavailable: 1`) |
| `profile --system` (and `--cgroup`, `run`, a confined `--pid` target) | refused before attach: the uretprobe self-probe's `perf_event_open` gets EACCES, and the refusal names `kernel.perf_event_paranoid` and `CAP_SYS_ADMIN` |
| `doctor` | paranoid row `warn`; `uprobe attach (self)` FAIL; tier T0 |

That requirement is gone on the default lane: the self-probe, the
live-discovery loader/export probes and the `doctor` self-uprobe all
attach through uprobe-multi links now, which `perf_event_paranoid` does
not gate. Measured 2026-11-07 on 7.0.0-38-generic at paranoid 3 and 4,
observer running as the unprivileged `nobody` user with exactly the
five-capability minimal set (`CAP_BPF`, `CAP_CHECKPOINT_RESTORE`,
`CAP_DAC_READ_SEARCH`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, no
`CAP_SYS_ADMIN`): `profile --pid` observed 120/123 completed calls with
`attach_mechanisms: ["uprobe-multi"]` and no attach failures,
`inventory --system` named the SoftHSM module with a caller edge, and
`run` counted completed calls (`scripts/ci/minimal-setcap.sh`; it has
26 rows when the saved paranoid value is 3 or 4 and 33 otherwise, and
runs on the CI host and the v6.6, v6.12, v6.18, 7.3 and 7.4 guest
kernels; all 33 rows passed in a local v6.6 guest on 2026-11-07). Measured the
same day on Fedora defaults (`perf_event_paranoid=2`,
`kernel.yama.ptrace_scope=0`, `kernel.kptr_restrict=0`, kernels 7.2.9
and 7.2.15): the same five-capability set passes all 33
`minimal-setcap.sh` rows — the paranoid-parametric rows at 2, 3 and 4,
including the strict `CAP_CHECKPOINT_RESTORE` row and every
missing-capability refusal row. So one minimal set serves both host
kinds: Ubuntu-style hardened sysctls (`perf_event_paranoid=4`,
`kernel.yama.ptrace_scope=1`, `kernel.kptr_restrict=1`) and Fedora
defaults; both keep `kernel.unprivileged_bpf_disabled=2` and lockdown
`integrity`. Stated plainly: at `perf_event_paranoid >= 3`, capturing
on the default lane needs the minimal set, never `CAP_SYS_ADMIN`.
Only `--attach-backend singles`
keeps the old rule (2026-08-25: `CAP_BPF`+`CAP_PERFMON` attached 0/136,
every failure `perf_event_open`).
On every kernel, manifest-free scanning of this same-UID non-descendant
additionally needs `CAP_SYS_PTRACE`. A target that is a descendant of the
observer, a target that opts in with `PR_SET_PTRACER`, or a permissive
Yama policy can remove that additional scan requirement. Cross-UID targets
remain subject to the same ptrace access check. These are host-specific
measurements, not a portable promise; run
`p11scope doctor --pid <pid>` against the actual target.

There is no `fs.suid_dumpable=0` or root-owned trusted exec dir requirement.
p11scope needs these five rights. A sixth, `CAP_LEASE`, is optional: it protects
programs when a library file is written over during a capture. With the five alone all
calls are counted as well, and p11scope says once on standard error that `CAP_LEASE`
is missing.

### Run without sudo

On a 6.6+ kernel the observer captures as an ordinary user with exactly
five file capabilities, no sudo and no `CAP_SYS_ADMIN` — the same set
on Ubuntu-style hardened sysctls and on Fedora defaults (measured rows
for both are quoted above). `p11scope doctor`
prints the exact one-line command for its own binary in the `minimal
setcap` row; for a binary at `/usr/local/bin/p11scope` it is:

```sh
sudo setcap 'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' /usr/local/bin/p11scope
```

To protect programs also when somebody writes into a library file during a
capture ([KI-60](known-limitations.md#ki-60)), add `cap_lease` to the list; in a
container that is `--cap-add LEASE`. Without it p11scope says so once and does
everything else.

On Linux 6.6 to 6.11 and RHEL 9 these five are not enough for a library on an
overlay whose layer p11scope cannot find
([KI-67](known-limitations.md#ki-67)): its calls are not counted, and the report
begins with that. Run p11scope as root there.

File capabilities follow execution, not the user: anyone who can execute
the binary captures with those privileges, which include reading other
users' processes and loading BPF programs. Restrict execution to a
dedicated group, setting ownership and mode before the capabilities
(changing them afterwards can clear the set), then verify:

```sh
sudo groupadd -r p11scope
sudo usermod -aG p11scope "$USER"
sudo chgrp p11scope /usr/local/bin/p11scope
sudo chmod 750 /usr/local/bin/p11scope
sudo setcap 'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' /usr/local/bin/p11scope
getcap /usr/local/bin/p11scope
```

Grant the set on the static release binary only: a file-capable dynamic
binary runs under glibc `AT_SECURE`, which strips `LD_*` and `TMPDIR`
for `run` children. Package upgrades replace the binary and drop its
file-capability xattr, so re-grant after every upgrade; `nosuid` mounts
ignore file capabilities entirely. On a packaged `/usr/bin/p11scope`,
every upgrade also resets the mode and group this recipe sets: keep
them with `dpkg-statoverride` (or the rpm equivalent) and re-run the
`chgrp`/`chmod`/`setcap` lines after each upgrade. As a service, prefer
ambient capabilities in the unit over file caps:

```ini
[Service]
User=p11scope
AmbientCapabilities=CAP_BPF CAP_CHECKPOINT_RESTORE CAP_DAC_READ_SEARCH CAP_PERFMON CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_BPF CAP_CHECKPOINT_RESTORE CAP_DAC_READ_SEARCH CAP_PERFMON CAP_SYS_PTRACE
```

That unit suits Ubuntu-style hardened hosts and Fedora-default hosts
alike. A root run under that bounding set lacks `CAP_SETUID`, `CAP_SETGID`
and `CAP_KILL`: `run` then fails its child identity drop with `EPERM`
instead of a needs-line (the unit above runs as `User=p11scope`, so it
needs no identity change). Treat the minimal set as root-equivalent for reading: anyone who can
execute a capability-carrying observer can observe other users'
processes, so restrict execution (a dedicated group and mode `0750`).
Inside a container or unit running as uid 0 without file caps, add the
grant to the container/unit definition instead of `sudo setcap` on a
binary (the xattr does not survive image builds and `nosuid` mounts).

Log out and back in for the group membership to apply, then run
`p11scope doctor` as yourself: the `effective capabilities` row lists the
held set, and any gap names the missing capability with what it enables.
The five-capability set deliberately omits `CAP_SYS_ADMIN`, so kernel
file-open learning stays off under it: doctor names `file learning
unavailable (needs CAP_SYS_ADMIN)` on its verdict line, and `--system`
captures file the named learning gap instead of learning later runs.
A capture missing a capability refuses or degrades with a plain `needs
CAP_...` line rather than a raw errno. `run` as root additionally needs
`CAP_SETUID`, `CAP_SETGID` and `CAP_KILL` in the invoking set for the
identity drop and child signalling; the observer keeps them whenever
they are held, and a container that drops them fails the child with an
`EPERM` instead of a needs-line. After setup a non-owned capture drops
`CAP_SYS_ADMIN` when its narrow grants cover the rest of the run (multi
backend with linked dynamics plus `CAP_BPF`, `CAP_PERFMON` and
`CAP_CHECKPOINT_RESTORE` held); owned `run` sessions never shed it, and
a `run` child never inherits any capability. `inspect` and
`inventory --capture scan` keep the full live set including
`CAP_BPF`/`CAP_PERFMON`: both load the short-lived kernel identity
witness for overlay/9p original-file proofs. Dynamic
loader/export probes link only where the
kernel's uprobe-multi pid filter is proven (a functional probe at startup;
6.10+, or 6.9.12+/6.6.y with the backport) — where it is not, they stay on
perf, which paranoid 3+ gates to `CAP_SYS_ADMIN`. The DEB/RPM packages set
no capabilities by default: granting the set is always the local
administrator's explicit step.

## PID namespaces

The kernel side numbers every task by its PID in the **initial** PID
namespace. Everything p11scope reads from `/proc` — the `--pid` argument,
`run`'s child, inventory callers, discovery subjects — is numbered in the
PID namespace of the **mounted `/proc`**, normally the observer's own. On a
host, in a container started with the host PID namespace
(`docker run --pid=host`), and in a Kubernetes pod with `hostPID: true` on a
real node, all of these are the same namespace and every command prints the
same PIDs.

An observer in a **nested** PID namespace — a kind or k3d node (whose "host"
PID namespace is itself a child of the real one), sysbox, or a container
without the host PID namespace — sees different numbers than the kernel.
The same mismatch arises when the mounted `/proc` belongs to another
namespace than the observer's: `nsenter -t <pid> -m` without `-p` keeps an
initial-namespace observer but serves the container's `/proc` (its PIDs
would never match the kernel's), and `unshare --pid` without
`--mount-proc` serves the host's `/proc` to a nested observer. p11scope
detects both halves:

- the observer's own namespace from `/proc/self/ns/pid` (the initial
  namespace has the fixed inode `4026531836`, `PROC_PID_INIT_INO`; an
  unreadable or malformed link counts as not initial);
- the mounted `/proc`: `/proc/self` must resolve to `getpid()` and
  `/proc/<getpid()>/status` must list exactly `getpid()` as `NSpid`;
  anything else (`/proc/self` missing, another number, an ancestor's
  multi-level `NSpid`) is a foreign `/proc`.

Either mismatch is treated alike, fail-closed. The second direction
(`unshare --pid` without `--mount-proc`) is refused even though the stale
host `/proc` would in fact name the kernel's PIDs: the refusal costs
availability, never honesty. Then p11scope:

- **refuses every PID-scoped capture** — `profile --pid` (either mode),
  `trace --pid`, `run`, and `inventory --pid` — before anything is scanned or attached,
  with an error that starts `pid-namespace-mismatch:`. Without this the
  kernel-side PID filter would never match and the capture would read zero
  calls while claiming exact observation;
- **refuses every capture** — any scope except `inventory --system` (every
  `--capture` lane), which warns and records the `pid namespace` gap
  instead of refusing — when the mounted `/proc` has no entry for the
  observer at all (`/proc/self` does not resolve, as under `nsenter -m`
  without `-p`), with the same `pid-namespace-mismatch:` prefix: p11scope
  reads its own `/proc/self` (the uretprobe self-probe, the trace `-o`
  link) and resolves every discovered process through `/proc`, so no other
  scope runs there. `doctor`'s `PID namespace` row FAILs;
- otherwise lets **`--cgroup` and `--system`** captures run — their kernel filter does
  not depend on PID numbering, so it matches correctly, and providers that
  were attached count correctly — but marks the observation `lossy` with the
  cause `pid_namespace` (nested observer) and/or `proc_namespace_mismatch`
  (foreign `/proc`), `verdict_detail: concrete_gap`: live discovery keys on
  kernel PIDs that cannot be resolved through `/proc`, so a provider loaded
  mid-capture can be missed and its calls go uncounted. A stderr warning
  says the same;
- gives `inventory --system` one scope-level gap (`subject: "pid
  namespace"`), so its `gaps[]` is never empty there. Its `/proc` scan sees
  only the processes the mounted `/proc` shows: in a nested namespace the
  host's processes are invisible, so a provider only they map is never
  discovered at all, by inventory or by a `--system` capture's scan;
- names both numberings in every document: capture evidence, the inventory
  document and the `inspect --system` document carry
  `"pid_namespace": {"observer": "initial" | "nested" | "unknown",
  "kernel_pids": "initial", "proc_pids": "observer" | "foreign"}`.
  `kernel_pids` are the PIDs the kernel reports (trace `pid`/`tid` lines);
  `proc_pids` are the PIDs read through `/proc` (`--pid`, `run`'s child,
  `handoff_child_pid`, inventory `callers[].pid`, inspect `processes`,
  discovery subjects), `foreign` when the mounted `/proc` is not the
  observer's own. They are the same numbers exactly when `observer` is
  `initial` and `proc_pids` is `observer`;
- `doctor` shows a `PID namespace` row: `ok` in the initial namespace with
  its own `/proc`, `warn` otherwise, and `FAIL` (exit 1, tier below T4,
  `PID scope unavailable` on the verdict line) when `--pid` was requested.

Capturing by PID from a nested environment requires the real host's
initial PID namespace with its own `/proc` (`nsenter` needs `-p`
with `-m`, `unshare --pid` needs `--mount-proc`).
`scripts/matrix/verify-pidns.sh` reproduces all of this without kind:
`unshare --pid --fork --mount-proc` for a nested observer, and
`unshare --mount` with a foreign `/proc` for the stale-`/proc` case.

<a id="kernel-floor-and-unsupported-environments"></a>

## Live host capability and unsupported environments

Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and
self-link capability under the current credentials, normally Linux 6.6+ or a
working backport. Capability is tested, never admitted by version. Missing
capability refuses before capture, output changes
or a user workload starts, including explicit `--attach-backend singles`.
Safe scoped Singles remains available on eligible hosts; PID Multi additionally
requires a proven kernel PID filter. Help, version, inspect, discovery, saved
report read/diff and genuine `inventory --capture scan` remain usable without
the live gate. Non-Multi live support may be reconsidered around 0.9.x; no
release commitment is made. Pre-6.12 kernel behavior — what falls back
or refuses, what still works, and the exact messages — is collected in
[Kernels before 6.12](known-limitations.md#kernels-before-612).

The following permission measurements are historical diagnostics. Their old
5.15 floor hints and exit-0 partial-capture behavior predate current host
admission. A live attempt on a host without usable Multi now exits nonzero with
a one-line refusal naming the cause before capture or workload side effects.

These earlier measurements came from a real host
(`docs/notes/phase5-unsupported.md`; two real bugs — a swallowed OS error,
and the historical 136 identical unexplained lines — were found while reproducing these
and fixed, not just described):

**No `CAP_BPF`/`CAP_SYS_ADMIN` at all** — fails at BPF map creation, exit
code 1, with the real OS error plus a hint naming what to check:

```
p11scope: starting attach session: loading BPF object: map error: failed to create map `STATS`: failed to create map `STATS`: Operation not permitted (os error 1)
hint: this usually means the environment cannot load or attach BPF programs at all — missing CAP_BPF and/or CAP_SYS_ADMIN (or root), a kernel lockdown mode, a kernel below the supported floor (>= 5.15), missing BTF (/sys/kernel/btf/vmlinux), or a restrictive kernel.perf_event_paranoid sysctl. See docs/notes/phase5-unsupported.md for what each looks like when observed.
```

**`CAP_BPF`+`CAP_PERFMON` but no `CAP_SYS_ADMIN`, restrictive
`perf_event_paranoid`, on the per-probe path** — map
creation succeeds. The 2026-08-25 measurement recorded 68 attach-failure
records/per-slot lines, each with the real `perf_event_open` refusal,
covering 136 probes. One synthesized summary line follows (on the measured
uprobe-multi path, the same capabilities attach 136/136; see
[Privileges, per environment](#privileges-per-environment)):

```
attach failed (slot 0): p11_return at /usr/lib/softhsm/libsofthsm2.so+0x265e0: `perf_event_open` failed: Permission denied (os error 13)
...
p11scope: 68/68 attach attempts failed, every one the same way — this almost always means the environment cannot attach BPF uprobes at all: missing CAP_BPF/CAP_SYS_ADMIN (or root), a kernel lockdown mode, or a restrictive kernel.perf_event_paranoid sysctl. First underlying error: p11_return at /usr/lib/softhsm/libsofthsm2.so+0x265e0: `perf_event_open` failed: Permission denied (os error 13)
```

The historical tool kept running with `attached_probes: 0` and
`evidence.completeness: "PARTIAL"`, returning exit code 0. That measured
behavior is retained here for diagnosis; live attempts on hosts without usable
Multi now refuse early and nonzero as described above.

**Missing BTF, kernel lockdown, kernel < 5.15** — not inducible on the
host this was measured on (BTF is present, no lockdown LSM loaded, kernel
is far above the floor). Not induced, not faked: these would hit the same
early-failure path as the unprivileged case above (same hint text, which
names BTF, lockdown, and the kernel floor explicitly), architecturally,
but that has not been observed on a real instance of any of the three.
Flagged as the weakest-verified claims in this section
(`docs/notes/phase5-unsupported.md`, cases 4-6).

None of the induced cases produce a panic, a raw verifier dump, or a
silent zero-count capture that reads as healthy.

## Overhead (measured)

Current numbers (v0.7.0, measured 2026-11-08 on quiet Fedora and busy dev
VMs): `docs/notes/2026-11-08-overhead-v070.md` — per-call cost per mode,
maximum exact rates, p11perftest and `pkcs11-spy` cross-checks. The table
below is the original v0.1.0 measurement, kept for history.

### v0.1.0 history (2026-09-28)

Measured by `scripts/bench-overhead.sh` against **unobserved SoftHSM2 —
deliberately the worst case** for this measurement: SoftHSM2's
`C_GenerateRandom` is microsecond-scale software crypto, so uprobe/
uretprobe trap cost, map updates, and ring-buffer submission are
proportionally largest relative to the call itself here. A network HSM
whose calls run milliseconds would show the same *absolute* per-call
overhead as a far smaller *relative* one. Read the numbers below as "the
cost on this workload," not "the cost everywhere." Full method and raw
per-run numbers: `docs/notes/phase5-overhead.md`.

Machine: kernel `7.0.0-31-generic`, CPU `AMD Ryzen AI 9 HX PRO 370 w/
Radeon 890M`, measured 2026-09-28 on the v0.1.0 release candidate.
Workload: `scripts/fixtures/hammer.c`, 1,000,000 back-to-back
`C_GenerateRandom` calls after a 1,000-call warm-up, 5 interleaved rounds
per condition (median and min..max spread, not a single number):

| Condition | median wall-clock (1M calls) | min..max | median ns/call | overhead ns/call |
| --- | --- | --- | --- | --- |
| unobserved | 784.4 ms | 777.5..1293.1 ms | 784.4 ns | — |
| `profile --mode metrics` | 4928.6 ms | 4835.9..7889.9 ms | 4928.6 ns | **+4144.2 ns** |
| `profile --mode profile` | 7576.9 ms | 7450.2..9419.7 ms | 7576.9 ns | **+6792.5 ns** |
| `trace` | 6289.7 ms | 6226.0..9726.0 ms | 6289.7 ns | **+5505.3 ns** |

**Overhead on this workload is large: about 6x wall-clock in `metrics`
mode and 8-10x in `profile` and `trace`**, 4.1-6.8 µs added to every
~0.8 µs unobserved call. This is a ceiling for SoftHSM2 hammered with no
per-call delay, not a typical figure. Against a network HSM's
millisecond-scale calls, the same absolute cost is negligible in relative
terms.

`metrics` pays for the uprobe/uretprobe traps and the aggregate map
updates. `profile` and `trace` also build and submit a per-call event,
which costs another 1.4-2.6 µs per call here.

**Event loss.** With the 4 MiB ring buffer (the default then) nothing was lost at
this rate. Every `profile` run reported `event_loss` 0, and every `trace`
run wrote all 1,001,005 calls (warm-up and setup included) with no `LOST`
record. The earlier measurement, with a 256 KiB ring, lost over 99% of
`profile` events. A faster or burstier workload can still overrun the
ring. `evidence.completeness` then reports `PARTIAL` with a real
`event_loss` count. The aggregate `functions[]` counts come from BPF
aggregate maps that ring loss never touches, so they stay exact. Trust
them over event-derived `mechanisms`/`sessions`/`logins`/`cgroups` and
`trace` lines in that case. In `--mode metrics` the ring is never drained
and `event_loss` is 0 by construction: a zero there means "not measured",
not "nothing lost". `scripts/verify-induced-gaps.sh` demonstrates loss
deliberately on a lighter workload (`docs/notes/phase2-induced-gaps.md`).

To re-measure on current builds, run `scripts/bench-v070-overhead.sh`
(defaults: `RUNS=5`, 1M `C_GenerateRandom` calls / 200k sign-ops per
percall condition; parts `percall`, `ramp`, `ceiling`, with `spy`
opt-in via `PARTS`). The v0.1.0 table above was produced by
`scripts/bench-overhead.sh` (defaults: `RUNS=5`, 1,000,000 calls per
condition). The new script needs:

- a non-root user with passwordless `sudo`;
- `gcc`, `softhsm2-util` and `python3` on `PATH`;
- SoftHSM2 probed at `/usr/lib/softhsm/libsofthsm2.so`,
  `/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so`, or
  `/usr/lib64/pkcs11/libsofthsm2.so` (override with `MODULE`);
- the pinned toolchains;
- the caller builds the release observer first (`P11SCOPE` and
  `DISCOVER` paths are required; the script builds nothing).

It works in a private directory under `$TMPDIR`.

## The evidence/completeness model

Every `observed-profile.json` carries an `evidence` section
(`docs/schema/observed-profile-v3.md`) ending in a `completeness` verdict:
`"COMPLETE"` or `"PARTIAL"`.

`PARTIAL` means one thing in every command: calls or data that you asked for
can be missing or wrong, and the coverage line says which. What is only less
certain, or left out because of the scope you chose, is a note below that line,
and the report stays `COMPLETE`:

- function names that follow the standard PKCS#11 table but are not confirmed
  from a second source, as long as no call of such a function had a mechanism,
  session or other argument that was therefore not read;
- functions that share one address, or that two provider files claim, as long
  as none of them was called;
- with `--pid`, child programs of that process: `--pid` names that one process,
  so their calls are not in the report. The note appears only when a child was
  seen, and gives no number when the children ended too fast to be counted.

Every command compares the same two times for each library: the beginning that
the report names ("since the probes attached", for `inventory` the moment when
the libraries of its first look had their hooks), and the moment when the last
function of the library got its hook. If the hooks came later, and a program
could use the library before, calls are missing and the report is `partial`
("a library was used before it was hooked"). This also holds for a library that
was mapped all along but builds its function list only when a program asks for
it. Calls made before the beginning are only told: "Mapped before the watch
started, earlier calls are not counted".

`inventory` follows the same rule, and gives the same note for `--pid`. It finds
libraries by looking at the programs about once a second, where the other
commands also follow the loader. So it says `partial` for three things that the
other commands can know:

- a program ended: a library that it loaded after the last look is not listed
  (`programs that ended, libraries loaded last may be missing`);
- a program that still runs loaded a library after the last look (`libraries
  loaded after the last look`);
- a look at the programs failed (`one look at the programs failed`).

A library or a program that came and went between two looks leaves no trace
there. A `complete` report of `inventory` that looked more than once says so in
one line; `profile` and `run` see such libraries.

Discovery normally scans the target's mapped memory. An optional `--manifest`
is explicit operator attestation of exact accepted function-name/offset claims,
structurally validated and corroborated against the scan when possible. Every
accepted object is opened once, hash-matched and pinned by file descriptor;
offsets must land in executable ELF segments.
`fstat` (inode, size, ctime) is re-checked before and after attach — attach is
refused on a mismatch — and during capture, where a change sets
`evidence.provider_changed` and forces `PARTIAL`. Inputs are capped at a 16 MiB
manifest document, and one manifest's objects share a 512 MiB batch byte
allowance enforced incrementally as identify reads stream (no object is
refused for its own size). Separately, one capture-wide 512 MiB attempted-I/O
budget covers memory scanning and scan-sourced file hashing across every
selected process, retry, and failed pin, with 256 MiB per scan operation
enforced incrementally as bytes stream (measured 2026-09-17 against libxul.so
at 183 MB on disk / 61 MiB readable data, the largest known real-world
object). Provider export
checks read only the object's ELF tables via demand paging, so a large
provider costs kilobytes of table reads rather than its file length.
Header tables over the parse bounds (64 KiB program headers, 1 MiB
section headers, each with its named gap) and dynamic spans or walked
totals larger than the whole production read window
(`ELF dynamic-symbol table is...`, `ELF tables are...`) are refused as
guards against crafted files — 64 MiB for an inventory pass, 512 MiB
for a `profile`/`trace` capture. Under `--cgroup`, one inventory pass
shares that single 64 MiB attempted-read window across every member and
every file it examines. One pass also shares a single 1M-unit
discovery work allowance across every member it scans (each decoded
table word costs one unit; snapshot bytes ride the I/O window, never
the work allowance, so re-reads cannot stall a pass before any
decode). A provider larger than one pass resumes across passes from
per-object decode cursors: each pass records how far every object's
table and interface sweeps reached, and the next pass continues from
those frontiers instead of restarting, oldest-unfinished-first, so
any app size is found. An allowance reached mid-pass names its
in-progress gap (done/total objects plus decoded tables) and the
next pass continues with a renewed allowance; a run stopped early
keeps one live in-progress gap in its terminal view instead of an
`exhausted` final state. Each pass carries its
file-derived inspection,
export, loader and table-refusal facts into the next pass, keyed and
pinned by file identity, size and change time. An unchanged object is read
once rather than on every pass while its facts fit the retained-fact
ceilings (128 entries per map and 16 MiB of accounted bytes); beyond
them the pass re-reads the file, spending more of the shared window (an
exhausted window names an I/O-ceiling gap) rather than dropping
coverage, and a changed file is always read again. Identity
hashing reads the whole file once
against the window allowance, and memory snapshots read in bounded
chunks — a large object degrades through a named gap when an
allowance runs out, never through a size refusal. Decoding stops at
512 accepted table candidates, 53,248 table entries, and 512 interface records;
the deep-scan cap (`--max-scan-pids`) defaults per scope: 1024 processes per
pass for `inventory --system` and for `profile`/`trace` captures, counting
user processes only (kernel threads never count toward it and stay in the
"processes in scope" total); `inventory --cgroup` pins at most 128 members
per pass and deep-scans 32 of them by default; the next pass goes on with
the others. A request above 128 is held to 128, and the pass then names that
limit as a gap when the cgroup has more members. In a larger cgroup the
passes take turns: `--key-operations` begins once all members were listed,
and the report says how far the passes are until then. Planning has 2,112 attach slots. Every bounded omission forces `PARTIAL`;
no retry renews a budget. On hosts where the per-CPU STATS table would exceed
`max(64 MiB, 1% of RAM)`, the ceiling sizes down at load instead (never below
512 slots); the capture then names the sized ceiling once on stderr and in
`evidence.slot_sizing`.

Kernel-side capture state has its own fixed limits, all disclosed in
`evidence.kernel_control` and each forcing `PARTIAL` when exceeded:

- **Identity budget (lifetime).** Detailed capture (`profile`, `trace`) gives
  each process it tracks a private identity ticket. The budget is **262,144
  tickets for the whole capture**; tickets are never reused. Under `--cgroup`
  and `--system`, *every* process created in scope spends tickets at fork
  time (parent and child), whether or not it ever calls PKCS #11. On a host
  creating about 5 processes per second the budget lasts about 14 hours
  (about 3.6 hours at 20 per second). Once
  it is spent, new processes in scope get no identity: their fork records
  are dropped and their calls count only as `semantic_capture_failures` and
  in-flight calls. Each refusal is counted in
  `evidence.kernel_control.identity_unavailable`, and
  `identity_budget_exhausted` reads `true`. For long captures of busy
  hosts, bound the capture (`--duration`).
- **Concurrent owners.** At most 16,448 threads can hold an in-flight call
  record at once; an admission beyond that is refused and counted
  (`start_insert_failures`, `kernel_control.owner_admission_failures`).
- **Owner health.** If the in-kernel call-ownership accounting ever detects
  an internal inconsistency, it stops *all* capture for the rest of the run
  rather than guess. The report then carries
  `kernel_control.capture_halted: true` with the finite reason names in
  `kernel_control.owner_poison`, p11scope prints one
  `p11scope: kernel capture halted ...` line to stderr when it first
  sees the halt, and the verdict is a concrete-gap `PARTIAL`: counts after
  that moment are missing, never silently smaller.

An optional manifest's missing or identity-mismatched object is ignored only
after one exact scan-opened table for that object covers every dropped claim
and remains admitted in the final plan. The fallback is per object and is
published in bounded, path/PID-free evidence. Malformed structure, permission
or arbitrary I/O failure, incomparable identity, non-executable offsets, an
ambiguous/incomplete replacement, and a stale sole source remain fatal.

**`COMPLETE`** requires that discovery found a module and planned a slot in
it, that no scan-only semantic claim remains, that the memory scan could read every target, that no module was refused
at the attach ceiling, that no module's targets went uncorroborated,
conflicted or ambiguous, that every discovery surface was fully acquired and
walked, that every planned probe attached, and that there are zero START/RV/
ring, cgroup, process-identity, semantic-state, process-creation, cancellation, async,
template, parameter-decode, or task-uprobe-link-loss gaps. A capture that observed nothing has no
failure to report, so "found something" is part of the verdict rather than
something a reader has to check separately. The schema document lists every
field and the explicitly informational exceptions.

**A written capture is `COMPLETE` only behind a proven stop.** Detaching a
perf link stops new probe invocations but does not wait for BPF callbacks
already running on another CPU, so the terminal snapshot is taken behind the
stop gate instead: on stop, p11scope refuses new callbacks, waits up to 5 s
for every admitted one to finish (quiescence), then drains its rings to the
positions read at that point and publishes before it detaches. A profile or
trace capture drains both the EVENTS and the DISCOVERY ring; a
`--mode metrics` capture reads its counts from maps finalized behind
quiescence, does not consume the EVENTS ring, and drains only DISCOVERY.
When quiescence is proven, no drained ring holds a record past those
positions, and the build is x86_64, `evidence.drain_proven` is true and a clean run is
`COMPLETE` (`verdict_detail: "clean_proven"`). Otherwise the final document is
downgraded to `PARTIAL` on the way out: `evidence.stop_quiescence` says
whether quiescence was `proven`, `unproven` (stderr also prints
`QuiescenceUnproven`, with the calls still in flight), or `not_reached`, and
whether a post-quiescence record reached either ring (an ungated writer,
also named on stderr). Other architectures always keep the terminal
`PARTIAL`: the proof relies on x86's fully ordered atomic add. The verdict
above still governs the live display during capture. A clean run whose drain
stayed unproven is `PARTIAL` with every concrete gap counter at zero — the
release lanes accept either clean outcome via
`scripts/check-capture-evidence.py: terminal_capture_is_clean`, which
requires `COMPLETE` exactly when the drain is proven.

`COMPLETE` describes the completeness of the accepted capture window. It is
not a claim that deliberately malicious native provider code truthfully
implements the ABI role named in its own function table.

Memory scanning itself is heuristic discovery. Scan-only discovery without
layout evidence is semantics-unverified and count-only: it retains aggregate
counts/RVs/latency but creates no semantic interpretation. Live and terminal
evidence are PARTIAL while scan-only semantic claims without layout evidence
remain. P11Lab joins reject scan-only modules without layout evidence, and
conflict modules. An accepted manifest authorizes only the exact
pinned object, offset, and canonical function name it attests; stale fallback,
hash agreement, path identity, and raw `{dev,ino}` never transfer that
attestation.

**`PARTIAL`** is forced by any single gap in that list — an attach
failure, ring-buffer loss, a template the in-kernel walk couldn't finish
reading, or a mechanism whose parameter decode never once succeeded
despite having a known decodable shape. `PARTIAL` is not a failure state
to hide from an operator; it is the tool refusing to claim more than it
saw.

**Why a `PARTIAL` report is still useful:** the aggregate BPF maps
(`STATS`, `RV_COUNTS` — what `functions[]` is built from) are the *count
authority*. They see every attached call and are never subject to
ring-buffer loss, so function-level call/error/latency counts stay exact
even when `mechanisms`/`sessions`/`logins`/`cgroups` (all built from the
event stream) are degraded by loss. `scripts/verify-induced-gaps.sh`
proves this directly: with a deliberately shrunk ring buffer, ~199,900 of
200,000 events are lost, yet the aggregate `STATS` map stays exact at
200,000 — the report correctly says `PARTIAL`, but the one number an
operator most often wants (how many calls, how many errors, at what
latency) is still trustworthy.

## Honest claims

What this tool proves, and what it deliberately does not claim to:

- **It observes a window, nothing outside it.** `capture.start`/
  `capture.end` bound every claim in the report. Absence of a call in the
  capture means **"not observed in this window,"** never "the application
  cannot do this" — a feature simply not exercised during the capture is
  indistinguishable from a feature the application doesn't have, and the
  report does not pretend otherwise.
- **Aliased table entries are ambiguous by construction, not a bug to fix
  later.** When two or more function names resolve to the same file
  offset (a common ELF-level artifact), their counts are reported
  together, grouped under `evidence.aliased`, because the observer cannot
  tell which name was actually called — there is nothing to disambiguate
  from a file offset alone. This is reported honestly as a group, not
  guessed apart.
- **In unsafe diagnostic captures, requested attributes are what the
  application asked for, never the key's effective policy.** Template
  attribute types and the 11
  policy-boolean flags are available only in a build compiled with
  `unsafe-unvalidated-metadata` and run with the matching flag; the default
  `allowlisted` release does not contain these pointer-following decoders.
  They are recorded as `requested: true` — what the app's `CK_ATTRIBUTE` template
  said. Whether the provider actually *honored* that request (granted
  `CKA_EXTRACTABLE`, enforced `CKA_SENSITIVE`) is a different question
  this tool does not answer; verifying effective policy against a
  candidate provider is `pkcs11-check`'s job, not this tool's.
- **A trace or profile is evidence of what happened, never proof of what
  cannot.** The corollary of the first point: a clean capture with zero
  errors over an hour is not a correctness guarantee for the next hour,
  or for a code path the workload never took during the window.
- **A same-namespace child subreaper stays a visible launcher link.**
  Init, the systemd user manager, container inits, pid-namespace
  boundaries and kernel threads are never shown as the launcher: the
  chain stops there, naming the caller's systemd unit beside an
  init-only parent. But a subreaper in the same pid namespace (`tini
  -s`, s6/runit, `--pid=host` runtimes) exposes no `/proc` flag, so the
  walk cannot tell it from the process that launched the caller and
  shows its real name honestly instead of guessing. A recorded parent
  proves parentage at admission, not operator attestation.
- **Concise launcher origins stay short on purpose.** The concise
  suffix shows a named parent (`app (from cron)`) or a `.service` unit
  for an init-only parent; scopes, transient units and nameless (`pid
  N`) links print no suffix there and stay in `-v` and JSON, which are
  always complete.

## Related docs

- [`docs/findings.md`](findings.md) — real cases found with p11scope, each
  with its command.
- [`docs/privacy/allowlist-v1.md`](privacy/allowlist-v1.md) — the
  field-by-field decoder inventory, policy boundary, and implemented
  hostile-pointer canary coverage, extended by
  [`docs/privacy/allowlist-v2.md`](privacy/allowlist-v2.md) (interface
  selection, attach mechanism, descendant rebuild, task-uprobe loss, and ABI
  refusal evidence).
- [`docs/schema/observed-profile-v3.md`](schema/observed-profile-v3.md) —
  the versioned `observed-profile.json` schema (current:
  `p11scope/observed-profile/v3`), the boundary for the planned integration
  with [p11lab](https://github.com/mingulov/p11lab).
