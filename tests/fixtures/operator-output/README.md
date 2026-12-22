<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Operator output fixtures

## Prebuilt G21 demotion inputs

On the development build host, the following prepares four small artifacts from
unchanged `tests/fixtures/public-cli/demotion-ledger.c` and executes their native
phase/ledger/topology controls without an observer or privilege:

```sh
TMPDIR=/var/tmp/p11scope-ws-tmp python3 -I \
  tests/fixtures/operator-output/prepare-demotion.py \
  --out /var/tmp/p11scope-ws-tmp/NEW_G21_INPUTS
```

The helper requires a new output directory, builds common/A/B/workload with the
same flags as `DemotionWorkload::spawn`, and prints temporary arrival-check
SHA256 values to stdout. It checks10 real calls (5A,2shared,1fence,2proof;
6successful and4argument-error returns), distinct provider roots, one physical
shared body and actual A-unmapped/B-retained topology. Temporary FIFO/ledger
controls are removed; the four needed prebuilt inputs remain. Neither these
native acknowledgements nor that ledger claim observer admission/coverage.

The test-only explicit prebuilt interface is `P11SCOPE_DEMOTION_PREBUILT_DIR=/absolute/directory`:
copy those four regular files into the test's existing private directory, then
reuse unchanged FIFO, mapping, callback and ledger assertions. The interface is implemented in
`DemotionWorkload::spawn`; it refuses relative, missing, symlink, nonregular or
nonexecutable workload inputs, with no fallback to compilation on bad opt-in.
Its Rust compilation and focused regression execution remain queued; this
helper native check alone does not qualify the Rust consumer or Fedora cell. No SoftHSM path
change is needed for this owned demotion fixture.

The current fixture permits one ten-call transition and caps64calls/256rows/
110seconds; it cannot produce live default-capacity diagnostic ring wrap. A
subsequent workload must create useful actual native reads/decisions rather
than call the recorder directly. Exceptional records include Withheld/Pending/
Rejected decisions as well as ownership transitions. One candidate is32physical
targets with distinct table pairs: ledger a changed count per pair and observed
pass, drive counted then shared-withheld phases until ordinary and exceptional
produced totals exceed24,576 and8,192, and finish with verified B recovery.
Actual record counts and truthful recent-history/reference status must be
checked after export; guessed records-per-call cannot satisfy either threshold.
Use the identical independently issued schedule with diagnostics disabled and
enabled, compare primary per-edge/API/count/loss facts, and report measured cost
separately. Fixture/runtime changes and installed execution remain open.

## Short startup-fence probe inputs

The same97prebuilt files also support an explicit `probe` workload mode:
exactly three A-only rounds,32real entry calls each, then an ordinary successful
stop. Provider B is never loaded and no shared/fence/proof phase is invented.
The independent native helper can check it with
`check_fixture(directory, counted=3, shared=1, probe=True)`. Its result explicitly
reports32physical caller/object pairs,96calls and three complete per-round
ACKs. Missing calls, foreign physical targets, wrong phases and unacknowledged
rounds fail. This native check establishes fixture behavior, not BPF attribution
or a startup-fence result; the short installed diagnostic probe is separate.

The new ignored selector is
`inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_pid_diagnostics_three_round_startup_probe_lp64`.
It uses the same absolute `P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR` input seam,
with freshly source-matched probe-capable C inputs, default1s production cadence
and a90s bound. Actual committed A1 triggers round2; actual A2, or A1 with
the exact caller-bound per-pair (1,2] startup-fence gap on all32pairs, triggers
round3. The terminal oracle accepts only genuine ordinary A3, or A2 with an
explicit per-pair AwaitingFence disposition and the third unit placed from
base2 on every pair. Both raw observation and exact retained-reference
checks are required. Each C round must finish before its next read PRE; that
read's POST must precede the next issued round. The probe exposes actual
read/decision facts, not a private checkpoint value. Compilation/installed
execution of this new selector remains separate from its native helper and
standalone validator checks; do not run the old long gate as a substitute.

## Paired default-ring useful wrap

The wrap oracle pins the per-edge projection (Sol round-3 ruling): each of
the 32 A edges reads 1, 2, 3 after rounds 1-3 and 260 after round 260 on
the ordinary path, or 1, 1, 2 and 259 all-32-fenced, with exact1-increments
after; each B edge reads exactly 1 (its own pair's proof, with no batching
premise). The validated disposition (k of32pairs fenced, all-or-none)
carries into final per-edge expectations and strict paired comparison:
both legs must share one disposition and compare exactly equal, with no
count replacement. Totals are independently fixed at 8,320-k across A
and 32 across B. Per-pair physical reconciliation stays separate from any
one edge: eligible A growth 8,320-k, withheld 160+k, terminal proof
266/base 265/staged 1 per pair with staged sum 32. A caller/object pair
excludes function offset, so the fixture provides one slot body per
distinct physical object (`libdemotion-common-00..31.so`):32genuine pairs,
each advancing one unit per round on its own A/B provider pair. The
original ten-call installed control is independent.

A separately selected short pilot,
`privileged_native_lane_pid_diagnostics_three_round_accelerated_pilot_lp64`,
uses a scoped thread-local10ms scan cadence through the same actual
`run_classic_finalizing`/NativeLane/coordinator path and unchanged default
recorder. Production builds and all unselected tests retain the1s cadence.
The pilot prints declared cadence, real elapsed wall time, actual pass count,
raw read PRE/POST values and actual per-kind footer totals. Its evidence applies
to the declared accelerated engine cadence; it does not establish default CLI
cadence or disabled/enabled cost. The scoped override restores on normal return,
nested calls and panic and cannot alter another thread's test. Run this short
pilot before choosing any longer one-pair schedule; no guessed per-call record
multiplier or arbitrary1200s expectation is an acceptance fact.

The new `diagnostics-wrap-ledger.c` physical entry-count fixture uses one PID,
32 indexed A/B2.40 table pairs and32common ELFs with one distinct real entry
body each at slots4–35. Provider A_i/B_i carries exactly its own slot4+i body
with local root/init helpers. Those bodies have the exact fixture type
`CK_RV(void)` and return0. This tests physical entry counting/ownership; it
does not qualify PKCS#11 semantics, API behavior or the104-slot ABI. Review
its table alignment through the matching real manifest before live execution.
The original ten-call control remains.

Build/check on the development host:

```sh
TMPDIR=/var/tmp/p11scope-ws-tmp python3 -I \
  tests/fixtures/operator-output/prepare-diagnostics-wrap.py \
  --out /var/tmp/p11scope-ws-tmp/NEW_G21_WRAP_INPUTS
```

The helper reuses the original C clock/VMA/hash/FIFO helpers, disables compiler
identical-function folding, verifies32distinct physical targets each against
its independently mapped common FD, proves each indexed provider links exactly
its own common object and no other, and runs192real calls over a small
schedule. Its missing/duplicate/wrong-slot/clock/return/target/ACK controls
are fixture oracle checks. They do not qualify diagnostics or BPF ring wrap.
Every round ACK must follow its32calls and precede the next round's first
call; ready/load/unmap/done ACKs must appear at their independently declared
schedule positions. The lightweight Python mutation control uses tiny owned
files and held-FD mappings; it does not replace the actual native topology
and192-call fixture check.

The ignored Rust selector is
`inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_pid_diagnostics_wrap_and_primary_parity_lp64`.
Supply `P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR` pointing at the controller-verified
97-file payload; no runtime compilation fallback exists. Match the prebuilt
Rust test binary/source and arrival hashes, hold the authorized host lane, and
use disk TMPDIR. A compiled test and the failed installed attempt do not qualify
the intended cell.

The bounded system wrap pair (cell 3) reuses the same schedule, fixture seam
and pinned A/B expectations under unfiltered system capture through
`inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_system_diagnostics_wrap_and_primary_parity_lp64`,
registered as a long cell in `scripts/run-privileged-lib-tests.sh`. Its export
validator requires a system header with an explicit null PID filter, owned-only
rows, and terminal pairs bound to the live-observed owned caller; its primary
validator admits the owned caller exactly once and rejects any foreign edge on
an owned module. Foreign-only presence is allowed, but any foreign diagnostic
record fails the cell. The same paired off/on
parity (one validated disposition, exact owned facts) applies.

Each disabled/enabled run issues exactly260counted rounds,4shared rounds,
then one fence and one proof round, each32indexed calls (one per pair). Native
ACKs and an independent per-slot ledger bind all8512calls. Each next counted
round waits for all32A edges at the actual committed production count
milestone validated against caller-bound gap evidence; each shared round
waits for its caller-bound retirement range `(260+r-1,260+r]`, with no module
identity and exactly32folded disclosures; load-B remains inside the existing observer callback
between passes. Expected primary edge projections are A260 ordinary / 259
fenced per edge (k validated fenced pairs) and B1 per edge (each its own
pair's proof). Per-pair physical reconciliation from the schedule plus ledger
gives 8,320-k eligible A growth, 128 shared-withheld, 32 fence-withheld
and staged sum 32: 160+k withheld entries over 8,512 physical calls.
Actual32Bplacements (each edge_total 1 on its own pair edge) and their
selected withheld fence prefixes must remain useful in the exported
diagnostics.

Retirement has no proven current module. Ordinary pending-count rejection's
per-sharer module ambiguity gaps remain a separate control and cannot replace
a missing caller/range unit. Folded public repeats alone do not prove32distinct
physical pairs. A complete bounded pilot additionally checks each opaque pair's
indexed A_i/B_i lineage, issued shared intervals once each, actual retained
read references and PRE/POST intervals, original fence and later B proof.
Duplicating one pair while omitting another fails even when totals agree.
Ordinary A growth has a pair-bound staged decision followed by a direct
publication with null pair/decision/read context. The oracle ties that stage
to the independently committed A milestone through its unique module; it
preserves those nulls. Pending recovery instead has its own correlated placed
result. Real producer-export controls cover both paths.

Before full measurement, the separately selected
`inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_pid_diagnostics_transition_pilot_lp64`
uses C=32/S=4, default cadence/capacities and its existing540s bound. It requires
the exact caller ranges `(32+r-1,32+r]` repeated32, A32 ordinary /31fenced per
edge, B1 per edge, complete unwrapped diagnostic history and the independent
native schedule/ledger. Missing, malformed, evicted or mismatched history and
shared/fence/proof deviations fail qualification. It reports measured settling;
it does not qualify the264-round wrap schedule, ring wrap or cost.

Both default rings must really evict: CountObservation eviction proves the
ordinary ring filled, and OwnershipTransition/CaptureHealth eviction proves
the exceptional ring filled. These categories have fixed routing. Their actual
evictions establish produced lower bounds of24576+ordinary-evicted and
8192+exceptional-evicted, without guessing records per call or treating mixed
CountDecision totals as per-ring counters. All footer kind totals must reconcile,
references must report retained/not-retained truthfully and recent B placement
must cover all32distinct pairs. Partial/unrun/failed cells cannot pass.
The full export also requires a shared-withheld suffix on those same terminal
pairs through the last independently issued shared unit. A partially evicted
first unit remains explicit, and only the common suffix with all original reads
retained is reported as proven; lost earlier rounds are never reconstructed.

Run the same independent schedule with diagnostics disabled/enabled and compare
primary count, entry observation, saturation/inflight, capture, presence,
coverage/loss and settlement facts after normalizing run-local IDs/timestamps.
Both legs must validate the same startup disposition; counts compare exactly
with no replacement. Each run has an explicit1200s bound; the pair runs at its
declared accelerated cadence (R-17):250ms for the pid cell,50ms for the
system cell (whole-machine scan load), about12minutes per pid cell (two
~6-minute legs) and about27minutes per system cell on the reference host.
This qualifies wrapping at the declared
cadence, not default CLI cadence, performance or cost. Report actual
runtime/output bytes. Controlled RSS/CPU/performance cost is a separate T10 gate.

The 400/258 default-cadence schedule (KI-1/KI-2: ~1326 passes/leg exceeding
1200s at1s cadence on any host) is retired; the shortened264-round schedule
(264 = 260 counted + 4 shared without fence/proof; 266 with fence/proof per
leg, 532 per two-leg cell) above replaces it with identical wrap and parity
assertions, parameterized to the live schedule. Both default-ring capacities
stay24576/8192. Ordinary margin is 224 records (<1%); longer counted runs
exceeded the former 900 s system bound live.

The native ledger's target device is the lexical `/proc/maps` device. Its Rust
postcheck uses `p11scope_manifest::identity::kernel_maps_key_for` on the held
common-fixture FD, rather than the separate `map_files` stat device. A real
Btrfs short-probe attempt exposed this distinction after completing its native
milestones; that failed attempt remains a failure. The separate loaded-file
custody checks still compare opened `map_files` identities like for like. The
normal regression exercises an actual held-FD mapping and rejects foreign
device/inode/offset facts; no capture admission guard is changed.

`capture_inventory_pair.py` prepares real saved-input diff origins through the
actual Inventory CLI. It uses the original ten-call prebuilt fixture twice and
captures only A's first five entries in each independent window. A complete
committed armed/mapped edge releases `ready`; a complete committed actual count5
triggers SIGINT. The original remaining five calls and every mapping/topology
handshake finish after observer reap, with the original independent ten-call
ledger oracle. It keeps actual native JSON stdout/file parity, loss/retirement,
image/provider and held-path checks. New output is required. Its bound is30s to
the native milestone and the existing60s graceful observer stop, with owned
failure cleanup. Invoke with absolute `--binary`, `--prebuilt`, `--out` and exact
`--source-revision` in the authorized lane; no compilation occurs. Then pass its
`before/snapshot.json` and `after/snapshot.json` to the existing
`tests/fixtures/cross-command-drive.py --binary ... --before ... --after ...`.
The five-entry ledger control is physical-entry evidence; this path claims
neither semantic API counting nor continuity across these independent windows.
Source controls pass; the new capture adapter needs its actual installed run.
