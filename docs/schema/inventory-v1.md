<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# `p11scope/inventory/v1`: module/caller inventory

Answers "which module is used by whom" for one scope (`--pid`, `--cgroup`, or
`--system`) over one snapshot pass or a `--duration` observation window.
The companion `inventory-v1.schema.json` in this directory is
non-normative: it is hand-maintained from this document for the upgrade
gates and may lag it; this prose is the contract.
Emitted by `p11scope inventory [--json | -o <out.json>]`.

Consumers must dispatch on the exact `schema` string
(`p11scope/inventory/v1`). There is no semver-style compatibility:
a new schema id means a new contract. Within v1, additive evolution
only — new optional fields and new enum labels, each documented here
(a label this document does not list must be read as unknown) —
never a changed meaning for an existing field. The one named exception
is the v0.7.2 departed-caller fold below: exited callers leave
`callers[]`, `edges[]`, `instances[]` and `semantic_edges[]` for
`departed_use`, so consumers that sum those arrays without reading
`departed_use` undercount. The schema id stays
`p11scope/inventory/v1`.

## PID numbering

`pid_namespace` (additive within v1) is the same object capture evidence
carries: `{"observer": "initial" | "nested" | "unknown", "kernel_pids":
"initial", "proc_pids": "observer" | "foreign"}`. Every PID in this
document (`callers[].pid`, `gaps[].pid`) is read through `/proc`, so it is
in the numbering `proc_pids` names; it equals the kernel's initial-namespace
PID only when `observer` is `initial` and `proc_pids` is `observer`.
`inventory --pid` and `inventory --cgroup` are refused (`pid-namespace-mismatch`)
otherwise. Cgroup refusal applies to scan, auto and native; userspace discovery
and native image identity both require initial task numbering. The refusal
precedes report, event and diagnostic output creation. In contrast,
`inventory --system` then also carries one scope-level gap (`caller`,
`module` and `pid` null, `subject` `pid namespace`) from its first pass on,
so a consumer reading only `gaps[]` still sees the incompleteness: the scan
sees only the processes the mounted `/proc` shows (in a nested namespace the
host's processes are invisible, so a module only they map is never
discovered), and callers that load a module after a scan pass can be
missed. See `docs/usage.md`, PID namespaces.

## Usage lane, settlement and retirement

`inventory --capture auto|scan|native` (default `auto`) picks the usage
lane. The scan lane reads `/proc` only: its document is exactly the one
this schema always described, every edge's usage coverage reads `unknown`
(`scan_only` or `not_admitted`), and the three keys below are absent.
`auto` runs the native lane when it can start and otherwise the scan lane
plus one scope-level gap (`caller`, `module` and `pid` null, `subject`
`native usage feed unavailable`, the reason in `reason`).

A native document adds to `observation`:

- `lane`: `"native"`.
- `settlement`: always `"unsettled"`. The Inventory object has no
  quiescence protocol, so a call in flight when the capture stopped may
  have left no witness row: absence of use is claimed only through
  `watched_no_use` intervals, which end at the last clean read before
  stop (`until_ns`), never through the stop itself.
- `retirement`: `"closed"` when every probe link had its close attempt
  within the stop budget (5 s plus 150 ms per per-offset link, or plus
  100 ms per uprobe-multi link and 10 ms per entry in it; at most 10 s),
  `"unsettled"` when the budget passed first; then `gaps[]` also holds
  `subject` `native capture retirement unsettled`, and the probes are
  reclaimed (blocking) after the document is written.
- `attach` (additive): how the native lane attached the provider entries.
  - `selection`: the operator's `--attach-backend`, `"auto"`, `"multi"`
    or `"singles"`;
  - `mechanism`: `"uprobe-multi"` (one immutable link per provider object
    per extend, chosen by a functional probe) or `"per-offset"` (one link
    per entry), spelled as the classic `evidence.attach_mechanisms`;
  - `fallback`: why `auto` runs `"per-offset"` (the probe or the
    uprobe-multi preparation failed), else `null`;
  - `scope_filter`: under `--pid`, what keeps other processes out besides
    the in-BPF PID guard: `"kernel-pid+bpf"` (the uprobe-multi links name
    the target; the kernel pid filter was proven to cover every thread)
    or `"perf-task+bpf"` (each per-offset link is bound to the target's
    task); `"bpf-cgroup"` under `--cgroup` (all-process links restricted by the
    frozen retained-root BPF filter); `null` under `--system`.
- `lifecycle`: the lifecycle feed's own account. The native lane drains
  the kernel's 2 MiB lifecycle (exec and exit) ring every 10 ms,
  including while a pass collects `/proc` on a worker thread; it stages
  what it drained after that pass's scan, in drain order. The ring's
  high-water fill is `P11SCOPE_STAGE_TIMINGS=1` stderr telemetry only
  (the pass lines and the stop line); it is not a key here.
  - `records`: lifecycle records drained;
  - `ring_loss`: records the kernel could not queue because the ring was
    full, as counted at the last readable health read;
  - `malformed`: malformed records;
  - `failed_quanta`: drains stopped by an undecodable record;
  - `recovery_rescans`: passes started at once, without the interval,
    because a loss was found. A recovery rescan is never followed by
    another. It admits what the lost records would have announced; the
    loss itself stays: the `native capture lifecycle evidence lost` gap
    and its demotion apply for the rest of the capture.

The native lane attaches in batches across passes: the activation
receipt and every pass receipt still holding deferred endpoints stage
one gap with `subject` `native endpoint attach deferred` per affected
module (and one run-wide gap for deferred endpoints no module claims),
with the receipt's still-deferred count in `reason`. Calls made through an
endpoint while it is deferred are never counted, so the module's
counted uses are lower bounds. At stop one summary gap appends per
module (plus the run-wide one when it applies) while every per-receipt
row stays, so `gaps[]` and the event stream stay append-only with
equal indices; concise text folds each module's rows under its
summary to one line. The summary `reason` reads `attach finished
late: {total} endpoint(s) deferred over {passes} pass(es) (all
attached by stop); counted uses are lower bounds`, or `attach
unfinished at stop: ... ({attached} attached by stop; {failed} failed
to attach; {still} still deferred at stop); counted uses are lower
bounds` when some never attached, naming only the non-zero outcomes,
where `{total}` is the distinct deferred endpoint count and each
deferred endpoint lands in exactly one outcome (a deferred endpoint
that later failed counts as failed); when the total exceeds the
per-pass peak the parenthesis also names it (`peak {max} in one
pass`). Only scan-pass receipts count toward the pass span and peak:
the activation receipt folds ids and stages rows but is not a scan
pass. Endpoints no pass receipt ever deferred — deferred only by the
activation receipt — summarize without a pass span or peak: the
`reason` reads `attach unfinished at stop: {total} endpoint(s)
deferred at stop ({still} still deferred at stop); counted uses are
lower bounds` (or the finished-late head when later passes attached
them all). This shape arises on zero-pass startup stops whose
activation deferred, and whenever later passes attach everything the
activation deferred without deferring themselves. Each
summary attributes where its receipts did. Endpoints that
failed to attach (sticky, never retried) keep their own gap with
`subject` `native endpoint attach failed`. Any of these gaps forces a
`PARTIAL` verdict.

In the native lane an admitted edge no coverage note reached reads
`not_attached`, never `scan_only`. When the observer's `/proc` numbering is
not the kernel's (`pid_namespace`), native `--system` still binds witnesses
(through pidfd cookies, never PID numbers) but never claims a watch: every
admitted edge's coverage is `unknown` (`loss`) with a gap saying why.

## Cgroup scope

The top-level scope label is exactly `"cgroup"`; neither the operator path nor
descendant names appear as scope metadata. The retained root and current
descendants select bounded discovery candidates. Fresh begin/end membership of
the original held process generation is required at actual caller publication;
candidate enumeration alone grants no admission. Directory/member/byte/work
limits and cooperative cancellation produce finite incomplete gaps, never
complete absence or invented exit/unmap facts. `--max-scan-pids` limits deep
scans separately from traversal work.

Quiet cgroup edges use `unknown` with reason `scope_membership_unproven` when
otherwise covered: endpoint samples do not prove continuous residency and cannot
authorize `watched_no_use`. Existing valid counted history remains usable.
Same-image reentry retains its caller ID; a deferred successor need not have an
ID merely to retire an old image. Scoped native owners activate and refresh
inside the final cgroup membership bracket while an image-acquisition handle
is active, and suspend back to scan-pinned facts with a named gap when their
caller leaves a complete transaction, retires, or is proven to have exec'd at
a refresh check; without an active handle, activation stays unavailable with
a standing named gap and scan-pinned caller facts remain available.
The main thread services lifecycle evidence before scoped admission, then
publishes newly admitted targets before extending them and publishes native
receipts before output. Cancellation is cooperative at returning-operation
checkpoints; it cannot interrupt a blocked kernel operation.

Two recorded `"cgroup"` labels do not establish the same physical scope or
continuous counts. Offline comparison preserves independent windows and
`scope_completeness_unknown`.

## Privacy

Owner ruling FB-PRIV (2026-10-03): the document publishes each caller
incarnation's `pid`, `start_time` and `image.exe` (`dev`, `ino`, `mtime_*`
and `path`), read from `/proc/<pid>/stat` and `/proc/<pid>/exe` of processes
whose mappings hold a provider object — reads the scan lane already makes.
The native lane's witness rows bind through a pidfd cookie
query (live callers) or the scan lane's already-read start time plus exe
identity (short-lived callers, PID scope only), and no witness gap
carries the kernel tgid. No command line,
environment or argument is read or published, and no `comm` is retained
or published (start-time sampling reads the whole stat line and parses
around the comm field, discarding it). See the inventory
caller identity row of [privacy allowlist v3](../privacy/allowlist-v3.md).
Owner ruling (2026-11-07): the native lane additionally publishes each
unidentified caller image's executable (`modules[].unbound_use.executables`),
from the kernel `(dev, ino)` of the exec image joined by (domain, ticket)
plus three narrowly scoped userspace resolution sources: (a) a live
`/proc/<pid>/exe` with a start-time generation check — the starttime
from `/proc/<pid>/stat` (the whole line is read; the start field is
parsed around the comm field, which is discarded, never retained or
published), the exe link text, the exe mtime, and the mapped
`(dev, ino)` from opening `/proc/<pid>/exe` itself, refused under
pidns mismatch, incomparable clocks, or boottime skew; (b)
scan-learned identities, re-probed through a sticky per-path cache
(once per distinct path per capture); and (c) a lazy index of the
fixed system binary dirs — each confirmed in the mapped device
domain (a private one-page mapping read back from the observer's own
maps — the page is never touched), never by stat alone. Publication
decodes the kernel word to `dev: {major, minor}` through the shared
kdev decode, like `modules[].identity.device` — never the raw word
and never the stat-domain `callers[].image.exe.dev`. Still no argv,
environ, key, PIN, payload, `comm`, cwd, or cmdline. See the
unidentified caller executables row of
[privacy allowlist v3](../privacy/allowlist-v3.md).
`callers[].image.task_cookie` and `.exec_id` are always null in v0.2.0
(`owner_image` returns `None` everywhere in production); only a future
lane returning exact owner images would fill them, and publishing
non-null values needs a new allowlist row.
`callers[].launched_by` / `launched_by_gap` / `launched_by_origin` /
`launched_by_unit` publish each ancestor's `pid`, `start_time` and exe
basename under the caller launcher chain row of [privacy allowlist
v3](../privacy/allowlist-v3.md); no command line, environment, argument
or `comm` is read or published for ancestors.

App-hint extension (additive within v1, owner ruling 2026-11-08 as
corrected the same day): an admitted caller whose exe is a tabled
runtime (python, java, node, perl, ruby) may carry an optional
`app_hint: {"value", "source"}` (`source` one of `argv`, `comm`,
`unit`, `snap`), sampled once at admission beside the exe read — one
grammar-proven argv token (script, `-m` module, `-jar` jar, main
class), comm only when it matches the script-position token of the
same cmdline sample (python/perl/ruby; a rewritten process title
never matches), or the cgroup leaf (snap name, service unit with
template instances truncated to `name@`, app scope). Shells and native
executables get no hint and no read; the key is absent when unknown,
never null. No environment, `-c`/`-e` text, or flag value is read or
published; any container/pod-shaped cgroup component suppresses the
hint, and container display stays under the `--caller-metadata`
opt-in. The exe identity and process start time are re-read after
sampling and must match. The hint is a point-sample display label
only: it never keys, merges, or splits callers, edges, or admissions,
and never proves an app identity. See the app identity rows of
[privacy allowlist v3](../privacy/allowlist-v3.md).

## Clock and units

- `clock.basis` is always `CLOCK_MONOTONIC`; `clock.unit` is always `ns`.
  Every `*_ns` timestamp is nanoseconds on that clock.
- Caller `start_time` is raw `/proc/<pid>/stat` starttime in
  `start_time_unit` (`clock_ticks_since_boot`), for incarnation
  comparison only — never wall time.
- Entry `cap` is `18446744073709551615` (`u64::MAX`): counts saturate
  there and set `saturated`; they never wrap.

## Model

- `callers[]`: one record per *retained* caller incarnation — one
  (pid, start-time) generation running one executable image. `id`
  (`c0`, `c1`, …) is stable for the capture, minted monotonically,
  never reused: PID reuse and exec retire the old incarnation and mint
  a new one. A caller whose process is proven exited or exec-retired
  keeps its row until a published presentation has rendered it; the
  coordinator then folds the row into
  `budgets.callers.retired` (additive within v1) and removes
  it; rows that carried attributed calls fold their edges and instances
  into the per-module `departed_use` aggregate first (v0.7.2; counted
  in `budgets.callers.retired_with_calls`), so a busy host never fills
  the caller budget with churn. Contract change: exited callers no
  longer appear in `callers[]`, and their rows no longer appear in
  `edges[]`, `instances[]` or `semantic_edges[]` — consumers must read
  `departed_use` for folded history (see the migration note in
  CHANGELOG.md). The retired ID
  stays refused as a bounded ID range (`budgets.callers.late_refused`
  counts late evidence), so a late mapping never invents a caller with
  no row, and gaps keep naming the folded caller by label, while live
  pair targets drop into the Dropped machinery with their staged
  absolute. A row still referenced by pending work, an owner, a
  handoff, a pending binder row or the capture target keeps its facts
  until that consumer releases it. `image.authority` is `native_exact`
  (BPF task-cookie/exec-ID identity) or `scan_pinned` (pidfd/start-time
  pin with exe-identity exec detection); `exec_observed` is false when
  the exe identity was unreadable and exec changes were undetectable.
  `lifecycle` is `mapped`, `exited`, `exec_retired`, or `unknown`
  (with `lifecycle_reason` whenever the state is not plainly mapped).
  `launched_by` (additive within v1) names who launched the caller: up to
  four raw ancestors, nearest first, each with its `pid`, `start_time`
  (`clock_ticks_since_boot`, for generation comparison like the caller's
  own) and exe basename (`exe`), plus an optional `label` hook (absent
  in v0.7.0; a future lane fills interpreter labels). Init (pid 1 of
  the scope's pid namespace), the systemd user manager, container
  inits, a parent outside the child's pid namespace (fewer `NSpid`
  levels) and kernel threads are never recorded, and neither is the
  observer-visible parent of a caller that is itself a container init;
  a parent younger than its child proves pid reuse and stops the walk.
  Same-namespace child subreapers stay visible links (no `/proc` flag
  distinguishes them). Runs of adjacent identical wrappers (same exe
  and label) collapse in output: one link keeps the nearest
  `pid`/`start_time` with `folded` counting the additional ancestors
  (absent when zero). An ancestor whose exe link could not be pinned
  to the statted generation carries `exe: null` with the named
  `exe_gap` reason (the exit for a proved recycle or a dead
  generation, otherwise the unreadable link). `launched_by_origin` is
  `chain` (real ancestors), `init_parent` (the immediate parent is
  init-type, or there is no parent in this pid namespace; `launched_by`
  is empty, no gap is emitted, and `launched_by_unit` carries the
  caller's systemd unit/scope or null) or `gap` (empty chain with a
  stop gap). The unit follows `sd_pid_get_unit` (first valid unit past
  the leading slices of the `0:` cgroup path, under systemd's
  unit-name validity rules), or `sd_pid_get_user_unit` when
  `user@<uid>.service` is the first non-slice component (the first unit
  after the user manager, or nothing); a mid-path `user@` occurrence is
  a delegated name and leaves the system rule in place. A boundary
  above real ancestors ends the walk
  with no gap; any earlier stop keeps the ancestors read so far plus
  `launched_by_gap` (`subject` `caller parent chain` with a named
  `reason`: the launcher exited before read, hid behind `/proc`
  hidepid, the chain was truncated after four ancestors, or the cgroup
  transaction sampled no parentage). Chains are frozen at admission;
  counts and caller identity never change.
  Under `--system`, every process with attributable mappings registers
  as a caller on every pass, whatever `--max-scan-pids` is: a process
  the deep-scan cap left unselected registers when its `/proc/<pid>/maps`
  shows an executable (`x`) mapping, by exact `(device, inode)`, of a
  provider object a deep scan of another process pinned in the same
  pass, and every executable range of it is proven to be that very file
  (a *maps match*, below). A process is a caller of an object only
  through an executable mapping of it: ranges without `x` are neither
  proven nor counted, so a process that maps a provider file only
  without `x` (a scanner `mmap`-ing it read-only, or a loader between
  its first `r--` mapping and the text) is not its caller, and is no
  loss and no coverage gap (since v0.3.0 for maps matches; a deep scan
  has always examined only objects its process maps executable). The
  cap bounds only how many processes are deep-scanned, i.e. the
  discovery of objects no process seen so far maps. A collected member's
  mappings project onto a caller only when its generation joins the
  incarnation reconcile holds for the pid: equal start times (both
  present), and for a maps match equal exe identities (both present; a
  deep scan refuses only when both were read and differ). Members that
  fail the join are not projected (their existing edges read
  `uncertain`) and are counted in one `caller generation join refused`
  gap per pass by category (`generation_changed`, `exec_changed`,
  `confirm_unreadable`).
- `modules[]`: one record per distinct physical module instance,
  keyed by (device, inode, SHA-256) — never by path. Two callers
  mapping different objects at the same path are distinct records;
  the path list is an attribute. `admission` carries the scan-only
  verdict (`admitted`, `refused`, `unresolved`) with class, endpoint
  count, and reasons, plus the scan-only note: manifest corroboration
  was not consulted. The run's attach set is the only admission
  source: `admitted` means the attach set holds the module's
  endpoints for this run. An object the attach set never judged (no
  comparable pin or digest) never reads `admitted` — the catalog's own
  admission is not taken over: it reads `unresolved` (or the
  catalog's `refused`, since nothing attaches either way) with a
  reason saying the attach set did not judge it. Within that one
  source the verdict only rises (`unresolved` < `refused` <
  `admitted`) and never falls back, so a module the attach set admits
  after a first refusal reads `admitted` — an instrumented module never
  reads `refused`; a lower later verdict is not applied but is
  disclosed in `reasons` (deduplicated, at most 8 entries).
  `admission.history` (additive within v1) lists each rise as
  `{from, to, at_ns}` in order (`[]` while the first verdict stands, at
  most two entries), and each rise is also a `module admission changed`
  gap. The verdict is judged against the Inventory
  endpoint budget (`--max-endpoints`, default 32768, range 1..=131072), not the 512-slot detailed ceiling
  `inspect --system` reports, so the two can disagree either way: an
  object `inspect` refuses can read `admitted` here, and one it admits
  can read `refused` here. Each pass lowers under that budget. An
  unaimed pass — system or cgroup scope without `--module` — keeps the
  same shared-scope reserve `inspect` applies to unaimed captures
  (uncorroborated providers — unlinked heuristic tables, proxy closure
  arrays — leave the larger of one quarter of the selected limit,
  rounded down, and 104 entries reserved, capped by the selected limit;
  below 104 the whole budget is reserved). A pass the operator aimed —
  `--pid`, or `--module` naming the providers to capture — admits
  first-come in discovery order with no reserve, as
  `inspect --system --module` does, and
  endpoints admitted earlier in the run stay counted
  for the whole run: an endpoint ID is never reused, so a module can be
  refused once earlier modules hold the budget. Refusals by the run's
  attach set — the run-lifetime endpoint or module-record budget, an
  object that could not be resolved or retained, and a module whose
  object changed identity since its endpoints were taken — are also
  recorded in `gaps[]` (`inventory attach set refused module`, or
  `inventory attach target changed identity`), once per module and
  refusal kind (bounded: past the bound one `inventory attach set
  refusal gaps bounded` gap is recorded and later refusals live in
  their verdicts only); a refusal by one pass's lowering reads `refused` with
  its reason and no gap.
  `lifecycle` is `mapped`, `unloaded` (a complete rescan proved it
  gone; sticky in `unloaded_observed` even across a reload), or
  `unknown` (no live mapping evidence remains).
  `unbound_use` is `null`, or `{first_ns, rows, reasons, entries,
  images, images_saturated, pids, pids_dropped, executables}`:
  native witness rows of this module that no caller edge carries —
  positive, monotonic module-level use, never attributed to a caller by
  pid. Only a row whose witness endpoint belongs to this one admitted
  module counts here; each row counts on at most one module. `first_ns`
  is the earliest row's first-association instant, `rows` the row count,
  and `reasons` counts rows per reason code: a binder reason (see
  `observation.native_witnesses`) or `no_mapping_edge` (the row bound to
  an identified caller incarnation that has no mapping edge to this
  module; a witness never invents a mapping). `entries` is the folded
  entry-count lower bound over the single-module rows: each staged
  row's held count at drop, saturating (a refresh read after the drop
  never merges, so a still-running producer's later entries are not
  included; a row read after its process exited carries all of them).
  `images` counts distinct unidentified caller images on this module —
  one per (capture domain, task cookie) that reached the committed
  single-module path — so one short-lived command calling the provider
  counts once however many rows it left. `no_mapping_edge` rows never
  count (their caller is identified), and the cookie itself never
  publishes. `images_saturated` is true once the per-module bound
  (4096, LIM-1, never lowered) is hit: `images` is then a lower bound.
  `pids` lists one `{pid_host, first_call_ns}` per collected image,
  oldest first call first: the kernel tgid in host (init-namespace)
  numbering with the earliest row's first-association instant.
  Historical only — never the process now holding that number — and
  never deduplicated (two images of one tgid list twice). The numbers
  themselves are never re-read through `/proc` and never a name;
  executable naming (the next paragraph) is the only `/proc` read
  over these images. `pids_dropped` counts the
  distinct images the bound turned away; the list is complete while
  it is zero.
  `executables` carries one complete executable record per collected
  image, in the same order as `pids`: `exe` (the resolved path, or
  null), `dev` (`{major, minor}`, the EXEC-joined kernel `s_dev` word
  decoded through the shared kdev decode — the mapped-device domain,
  like `modules[].identity.device`, and never the stat-domain
  `callers[].image.exe.dev`), `ino`, `resolution` (one of
  `proc_alive`, `scan_learned`, `system_index`, `path_unknown`,
  `exe_unavailable`, `no_exec_record`, `exec_record_lost`),
  `identity_ambiguous` (true when two or more distinct canonical
  paths verified to the same pair — btrfs snapshot clones across
  subvolumes share one kernel identity), `identity_candidates`
  (every verified spelling, sorted, the shown path included; the
  single spelling when unambiguous, empty when unresolved),
  `pid_host`, `first_call_ns`, and `calls_at_least` (the folded
  entry-count lower bound over this image's rows on this module; the
  calls that later readings of their counters brought are added at
  the end of the counting).
  A path reads exactly on the resolved verdicts; a nonzero
  `{major, minor}`/`ino` triple reads exactly when an EXEC joined
  (all zero when no EXEC joined or the kernel read failed). An
  ambiguous image keeps its shown path (a learned spelling when the
  scan taught the pair, else the first index spelling, each sorted)
  and discloses the collision beside it — never `unknown` — while
  the caller stays one caller with unchanged counts. A single
  candidate still misattributes when the true spelling was never
  learned or indexed: only known collisions disclose. The concise
  `unidentified executables` line groups the run-wide images by
  executable with call counts (five groups, five host pids each, the rest
  counted); an ambiguous group keeps the executable name first with the
  candidates' full paths beside it (`tool (ambiguous: /snap/a/tool,
  /snap/b/tool)`, the sorted-first two plus `(+N more)` past two —
  controls escaped, counts unchanged); the verbose per-module line
  names every collected executable with its host pid, `dev
  major:minor`/`ino`, resolution source, first-call time, and — when
  ambiguous — every other verified spelling. Absent in captures that
  predate exe naming.
  The first binder-reason row of a module records one `used by an
  unidentified caller image` gap; a `no_mapping_edge` row records
  instead a `native witness without mapping evidence` gap naming the
  caller (once per caller and module).
  Calls that the kernel counted and that are in no row have a gap with
  their number and the caller and `pid` of their process, also when the
  process is in no list of callers: `counted calls without a row` when the
  first count of a caller found no row, `rejected demoted count` for
  later calls, `revived folded count` for a caller that came back after
  its rows were folded. Rows and these gaps add up to the kernel's count.
  Two things to know when adding: equal gaps are one gap with `repeats`,
  so multiply its number by that; and calls of a module that is not
  `admitted` have no such gap.
  `caller exited before it could be identified` and its neighbours count
  something else: the calls whose key details are missing. Those calls
  can be counted in a row all the same.
  Witness gaps never carry a `pid`; the sole published tgid of an
  unbound row is its image's historical `pid_host` in `pids` above —
  the incarnation behind it is still what could not be identified.
  `departed_use` (v0.7.2) is `null`, or this module's
  aggregate of folded departed callers: proven-exited caller rows
  whose edges and instances left the snapshot after a presentation
  rendered them. The key is new but the fold moves rows out of
  `callers[]`/`edges[]`/`instances[]`/`semantic_edges[]`, so this is a
  contract change, not an additive one (see the `callers[]` row above).
  One caller's edges at several modules
  fold into each, so per-module caller counts may name one caller
  twice; `budgets.callers` counts each caller once. `first_ns` is the
  earliest fold instant, `callers`/`edges` the folded rows,
  `entries` the sums (`count`, `saturated` and `in_flight`
  rows, `first_min_ns`/`last_max_ns` bounds, `logical`/`forwarding`
  split as classified at the fold, per-observation counts and the
  coverage distribution with its instant bounds: `since_min_ns`, and
  `until_min_ns` (additive within v1) and `until_max_ns`, the earliest
  and the latest reading that ended the count of one of these callers;
  they have ended, so nothing of theirs is counted later, and calls that
  could not be added have a gap with their number; `mapped_before_watch`
  (additive within v1) is the number of folded edges with an
  `uncounted_before_ns`, see `edges[].entries.coverage`, and
  `uncounted_before_max_ns` the latest of those instants;
  `maybe_mapped_before_watch` and `maybe_uncounted_before_max_ns` are the
  same for `maybe_uncounted_before_ns`), `mapping` the
  state/evidence distributions with interruptions, instant bounds and
  the bounded distinct-reason set (`reasons_overflow` past 32),
  `semantics.labels` the per-label counts over folded edge rows and
  folded instance semantic rows, `mechanisms` one row per folded
  mechanism id in the edge-row shape (calls/errors summed, operation
  categories unioned, recency maxed, function/return provenance
  unioned under the live per-edge bounds with `truncated` ORed;
  `null` while no folded row held one), `mechanisms_overflow` the
  rows past the 256-per-module / 4096 run-wide bounds (their calls
  and errors still folded), `operations` the edge keys summed with
  the settlement accounted (`settled_machines/pending/detached/ open`
  end here; `settled_active` keeps the machines' category/state
  distribution under a 64-row bound with its overflow; `null` while
  no folded row held claims), `instances` the folded load lifetimes
  (state distribution, `settled_live` rows torn down at the fold,
  reason distribution, instant bounds, API-return sums, lossy rows
  and loss reasons), and `identities` the folded callers' named rows
  (`caller`/`pid`/`start_time`/`incarnation`/`exe`/`authority`/
  `lifecycle`/`lifecycle_reason`/instants/`exec_observed`/
  `metadata_status`) up to the 4096-per-module / 16384 run-wide
  bounds (`identities_saturated`, `identities_dropped` past them).
  `folded_instances` (additive within v1) keeps the folded
  instances' join keys (`id`/`caller` rows) under the same
  4096-per-module / 16384 run-wide bounds
  (`folded_instances_saturated`, `folded_instances_dropped` past
  them), so key-operation rows still join their provider and
  application after their instance row leaves `instances[]`.
  Launcher chains, app hints and metadata snapshots do not survive
  the fold (only the metadata status); coverage unknown-reason
  details stay in their gaps.
  `initialize` (additive within v1) is the per-module `C_Initialize`
  roll-up `{calls, ok, already_initialized, last_error_rv, status,
  detail}` over observed init returns since the semantic lane sealed,
  from joined (converted) and shed (unrouted) Events. `calls` counts
  every tapped return; `ok` counts `CKR_OK`; `already_initialized`
  counts `CKR_CRYPTOKI_ALREADY_INITIALIZED` (0x191), which proves
  initialised like OK; `last_error_rv` is the most recently observed
  other return as a `{rv, rv_hex, name}` row (`name` is the registered
  `CKR_*` name or `null`), or `null` when none was observed. `status`
  is `initialised` (an OK or already-initialized return was observed —
  proof that stands even under loss), `failed` (returns were observed
  but none proves initialised), `unseen` (sealed and quiet: `detail`
  reads "no C_Initialize seen since the semantic lane started" — the
  call may have run before the seal, so zero never claims "never
  initialised"), or `unknown` (the lane never sealed, or EVENTS loss —
  a `native capture events lost` or `native capture events loss
  unknown` gap — may have hidden evidence). Counts are exact
  observations since the seal; only the verdict fails closed.
  Boundary: the key is file identity, not load-instance authority —
  a same-file double-load (two loader mappings of one file, notably
  a `dlmopen` private-namespace double-load whose objects own
  distinct PKCS#11 session namespaces) merges into one record and
  one edge per caller. When the scan evidence shows the double load
  (duplicate executable file-offset coverage in the caller's
  process), the edge latches: its semantics read `unknown (same-file
  double-load)`, its calls establish no claim, and the `same-file
  double-load detected` gap names it; without that evidence the
  merge carries no marking. For `dlopen` in one namespace the merge
  is correct (same file → same loaded object → one session
  namespace). The additive instance projection below separates proven
  semantic instances; physical module and entry meanings stay the same.
  `provider_info` (additive within v1, Task 7 section version 8) is the
  per-module provider record `{cryptoki_major, cryptoki_minor,
  manufacturer, description, flags, library_major, library_minor}`
  from completed `C_GetInfo` calls, absent without a completed call.
  A refused (non-UTF8) string reads `null` with a `<field>_reason`
  reason beside it. Repeats are last-wins with no counters. See
  `Provider observations` below for the token/mechanism rows.
  An overlayfs copy-up pair is the converse: one merged path names two
  kernel files — the stale pre-copy-up lower file and the fresh upper
  file — and the identity key keeps them two records, each with the
  merge path in its path list. Both records publish the shared
  merge-view key `{dev, ino}`; each record's `sha256` is its own
  file's digest, which tells the two files apart whenever the
  copy-up changed a byte. A copy-up that changes no bytes (chmod,
  touch, an unwritten write handle) still admits the pair on the
  pre-copy-up marker alone, so the two records then share path,
  key, and digest with nothing to separate them. Inventory
  rows carry no `layer` marker; the capture profile's `discovery[]`
  row for the lower file does (`"layer": "pre_copy_up"` — see
  `observed-profile-v3.md`).
- `edges[]`: one record per (caller incarnation, module instance)
  pair. `mapping` is scan evidence (state `mapped`, `ended`, or
  `uncertain`, with first/last seen and an interruption count of
  observed mapped→absent→mapped transitions). `mapping.evidence` says
  how the latest mapping observation was established: `deep_scan` (a
  deep scan of the caller decoded it) or `maps_match` (the caller itself
  was not decoded: its maps, re-read under a pidfd/start-time pin with
  its exe identity unchanged across the read, show an executable mapping
  of the object's `(device, inode)`, and — because a maps key is not one
  file (btrfs renders one device for every subvolume while inode numbers
  repeat across subvolumes) — each executable range's
  `/proc/<pid>/map_files` entry,
  read while the pin holds, is the same kernel file as a self-mapping
  of the object the deep scan pinned and still holds open. Both sides
  are the kernel's mapped file as procfs renders it, never `fstat`
  (overlayfs has installed the backing file in the mapping since Linux
  4.19; before about 6.8 procfs renders that backing file, which
  `fstat` of the overlay path never shows, and from then on it renders
  the overlay file). Following `map_files` needs `CAP_SYS_ADMIN` or
  `CAP_CHECKPOINT_RESTORE`; without it nothing is attributed by maps).
  Two races are accepted, and both can affect only whether the
  inventory is marked complete, never an edge: the per-range
  `map_files` stats of processes that match no pinned object run
  without a pidfd/start-time pin, and the identities of examined
  (scanned, not-a-provider) objects come from the deep scan's read and
  are not held open afterwards.
  The per-range `map_files` stat is skipped for one kind of key: the
  held object's own self-mapped identity equals the key's
  `(device, inode)` and that mapping's filesystem is ext2/3/4, XFS,
  squashfs or EROFS, where one device and inode numbers that no two
  live files share make the key that file everywhere. tmpfs (32-bit
  wrapping inode numbers without `inode64`), btrfs, overlayfs (as
  rendered from 6.8 on), bcachefs, FUSE and network filesystems always
  prove every executable range. For maps matches, non-executable ranges
  at the key are never read, so a maps-key collision on a data range cannot cost an edge
  whose executable ranges are proven.
  Nothing about a confirmation or a proof is carried from one pass to
  the next: every pass re-reads a matched caller's maps inside its pin
  and re-reads every range that needs the proof. An identical maps line
  is not the same file across a pass (btrfs: another subvolume's file
  at the same address and path; ext4 and other identity filesystems: an
  unmapped file's inode number reused at once by a new file). An
  unmatched process whose examined range is no longer one mapping when
  it is read (unloaded, remapped or exited since the sweep) is confirmed
  the same way, so its fresh read decides rather than an unexamined
  count.
  Absence is authoritative (`ended`)
  only after a complete deep scan of the live caller: a module missing
  from a maps match reads `uncertain`. A maps match never comes from a
  ` (deleted)` mapping, an aliased key, a rejected
  key, or a filesystem whose inode numbers are not unique (FUSE,
  network filesystems, tmpfs mounted `inode32` or whose mount cannot be
  resolved). One transient proof failure never discards established
  edges: a pass that binds no provider key while a member's maps are
  byte-identical to the prior applied pass keeps that member's edges and
  records one `transient pass retained established edges` gap with its
  counts, instead of marking the edges `uncertain` and forwarding the
  pass's vacuous unexamined gaps. Members whose maps changed, and
  passes that bind a provider key, follow the ordinary rules above.
  So do callers without established edges — retention keeps edges,
  it never creates them — and every first pass, which has no prior
  applied pass to prove sameness against.
  `entries` is usage
  evidence from observed entries only: cumulative `count` plus
  first/last seen, an in-flight flag, and `observation` —
  `observed`, `unknown (not admitted)`, `unknown (usage observation
  unavailable)`, `unknown (count unavailable; use witnessed)`, or
  `unknown (usage observation lossy)`. A zero count with an `unknown`
  observation is not a fact about usage; a caller with zero observed
  entries is "mapped, quiet", never "active". Recency ("active now")
  is last-seen plus in-flight state, never a sticky bit; last-seen
  comes only from counted entries, at pass resolution: the instant of
  the witness read that observed the rise, never a BPF timestamp, and
  never per function, per thread, or per call time.
- `edges[].entries.coverage` (additive within v1): what this edge's
  usage columns can claim, per edge — never a run-wide flag. Always
  the nine keys `{state, since_ns, until_ns, first_ns, lossy, reason, detail,
  uncounted_before_ns, maybe_uncounted_before_ns}` (`null` where a key does not apply: `lossy` is a
  boolean only for `counted`). `uncounted_before_ns` (additive within v1) is
  set for `counted` and `watched_no_use` when a scan had shown the program
  with the library before the last probe of the library was set, or before
  the watch began again after a loss: calls made before this instant are
  missing from `count`, and nothing says how many there were. A few calls
  into functions whose probe was set earlier may be counted all the same.
  For `counted` it differs from `since_ns`, which is the first counted call.
  `maybe_uncounted_before_ns` (additive within v1) is that instant when it is
  not known whether calls are missing: the program was already running then
  (or its start time is not known) and was seen with the library only later.
  A scan that did not show the library changes nothing, because the program
  may have used the library and unloaded it before. At most one of the two is
  set. Both are `null` when the program started later, or replaced another
  one in its process later. The text says "mapped before the watch started,
  earlier calls are not counted" and "calls before the watch started may be
  missing". In v0.2.0 the producer emits `witnessed`, `watched_no_use`
  and `unknown` only; since v0.3.0 the native lane also emits `counted`
  (C7). `state` is:
  - `counted`: a counting feed (actual call observations) covers the
    edge since `since_ns`; `count` and `last_seen_ns` are meaningful.
    `count` is a saturating lower bound of entries on the module's
    attached endpoints since the pair's first record, including calls
    that returned errors; reads mid-capture are lower bounds, only the
    post-stop read is final. An edge reads `counted` only when its row
    is bound to an admitted caller incarnation and its count is ≥ 1.
    `lossy: true` means the count is a lower bound: usually records
    were lost (a zero then reads `unknown (usage observation lossy)`),
    but when `detail` is `the PID target exited` the sole cause is a
    clean PID-target exit (no records dropped) — the count ran until
    the exit. A zero with the exit detail still reads `unknown (usage
    observation lossy)`: a lower bound of 0 does not prove no use.
    Any later generic loss clears the exit claim.
    `until_ns` is `null` while the counting runs. Once it has ended
    (`observation.counting_ended_ns`), it says through when the count is
    complete: every call that entered from `since_ns` to `until_ns` is in
    it. That is the start of the last complete reading of the counters;
    a row with later calls that could not be added names the last
    reading that was, and a gap gives their number and the reason.
    The text view then words the row as "counted exactly for X (counting
    ended Y ago)", not "for the last": X runs from `since_ns` to
    `until_ns`, and Y from `until_ns` to `observation.ended_ns`.
    `observation.counted_until_ns` gives this instant for the report as a
    whole: one reading takes the counters of all libraries, and it is the
    start of that reading, the earliest of them. A row whose own
    `until_ns` is earlier is complete only that far. The coverage line of
    the text view gives it as the time after `observation.started_ns`, when
    `observation.ended_ns` is at least a second later, and always with `-v`.
    Later calls are never counted: `observation.ended_ns` also covers
    the removal of the probes, which can take seconds. Calls that only a
    reading after the end shows are in a gap for the program, also the few
    from before the end that the last reading did not have.
  - `witnessed`: use was witnessed (first at `first_ns`) but nothing
    counts it — `count` stays 0 for old consumers, `observation` reads
    `unknown (count unavailable; use witnessed)`, and the dashboard
    activity reads `used (recency unknown)`, never quiet. Since v0.3.0
    the native lane counts every bound row, so it emits `counted`
    instead; `witnessed` remains for scan-lane and Detailed-subset
    witnesses. A native
    `CALLER_USE` row witnesses an edge only when the binder binds it
    to this caller incarnation (see `observation.native_witnesses`);
    the row is use of the admitted module whose endpoint set holds
    the row's first entered endpoint (the same endpoint set a watch
    negates). When several admitted modules share that endpoint, the
    row witnesses this edge only if this is the only sharing module with
    an edge to the caller; otherwise it records an `ambiguous shared
    endpoint` gap per sharing module and witnesses nothing. A row that
    does not bind is module-level `modules[].unbound_use` (single-module
    endpoints only), never this edge. A shared endpoint can still read
    `watched_no_use` for each sharer: a watch negates use of every
    endpoint the module holds.
  - `watched_no_use`: every endpoint of the module is attached for
    this caller since `since_ns` with clean health, and no use was
    seen: the zero is a fact (`observation` `observed`). `since_ns`
    never precedes the last health regression's detecting read (a
    watch noted later starts there). `until_ns` is `null` while the
    native capture runs; when it stops, every watch ends at the last
    witness read that proved clean health and held scope custody —
    never past the start of the last discovery read before it that
    drained the lifecycle ring, so a lifecycle loss found later (even
    after stop) can never fall inside the interval — and
    `since_ns..until_ns` stays a frozen fact (a watch no clean read
    proved reads `unknown`/`loss` instead). A PID scope custody that
    becomes unproven or lost before stop (an exec of the target, its
    leader exiting, its exit, lost lifecycle evidence) ends every watch
    the same way, at the earlier of the custody instant and the last
    clean read, records a `native capture scope custody unproven` gap,
    and no watch starts after it. A watch also needs the capture's
    `CALLER_USE` seen set below its pair limit with no row unrecorded
    past it: once either fails, no watch starts and no read extends one
    (an ongoing interval ends at stop at the last read before). The
    watched interval also
    ends when the edge does — caller retirement or a complete-absence
    unload (`mapping.state` `ended`, `mapping.last_seen_ns`); the state
    then reads as the frozen fact for that interval.
  - `unknown`: nothing can be claimed; `reason` is one of
    `scan_only` (no native usage producer runs — every edge of a
    scan-only run), `not_admitted`, `not_attached`, `attach_failed`,
    `identity_unavailable`, `capacity_limited` (`detail` names the
    resource), `loss` (`detail` says what was lost),
    `retired_before_coverage`, `use_before_admission`,
    `caller_exited_before_match` (since v0.7.0: a post-admission exit
    left the row unbound),
    `pending_first_use`, or `uncounted` (since v0.3.0, C7: a
    CALLER_USE pair insert failed, so some pair has use but no row
    and absence proves nothing — `detail` names the
    `PairInsertFailure` evidence, `observation` reads `unknown (usage
    observation unavailable)` with a zero no consumer reads as fact,
    and no watch starts again in the capture).
  - `use_before_admission` (native lane): a `CALLER_USE` row whose pid
    is this caller's pid was not bound to it — typically a use before
    the caller's admission (`before_admission`), or any other unbound
    reason. The kernel records only the first use of each (image,
    module) pair and never deletes it, so a later use leaves no row and
    no watch of that module can be a fact. The edge reads unknown for
    good: an ongoing or frozen watch is replaced, none starts again,
    and it holds whichever is read first, the row or the admission.
    Fail-safe by pid: a row of an earlier process that held the same
    pid also downgrades the callers of that pid admitted when the row is
    read; a caller admitted later is spared only when both start times
    are known and differ. Rows of exited pids, or of pids now naming
    another process, are pruned (`budgets.native_preadmission.pruned`).
    Past a bound of 4096 held (pid, module) pairs every watch of the
    capture reads `use_before_admission`, with a `native pre-admission
    rows past their bound` gap. Positive history (`counted`,
    `witnessed`) is never downgraded. The reason names what first voided
    the watch: a watch a loss already demoted keeps `loss`, and a later
    loss leaves `use_before_admission` in place (a loss demotes watch
    intervals only); no watch starts again either way. The same
    first-wins holds against `uncounted`, which demotes watch intervals
    only and is itself never downgraded once read.
    A row that lifecycle loss left unbound (`lifecycle_loss`) downgrades
    the same way but reads `loss` (`detail`: the lost lifecycle
    evidence), since the loss, not an early use, is what it shows.
    A `no_live_caller`/`caller_exited` row provably inside the holder's
    lifetime (its admission is at or before the row, and a retired
    holder's observed exit is strictly after it) downgrades the same way
    but reads `caller_exited_before_match`: the caller exited before the
    row could be matched, not before admission. Under PID scope only, a
    short-lived caller whose retained identity is unambiguous (exactly
    one retained incarnation held the tgid when the row was read, with a
    proven start time and exe identity, an observed exec detector, and a
    mapped or exited lifecycle; the row falls inside its monotonic
    lifetime; the witness batch holds PID custody or a clean exit proof
    for the original incarnation; BPF hook and admission stamps share a
    comparable clock; and no exec, recorded PID reuse, lost lifecycle
    evidence, or competing image is recorded at or after its admission)
    binds instead and counts on the edge. The fallback is PID-scope-only
    because the kernel binds PID-scope entry probes to the original
    task, so a row recorded while the original task lived still names it
    even if the pid is reused later; in cgroup and system scope the same
    row is ambiguous and stays unbound. The holder count is evaluated
    once, at the read: a second holder admitted fresh after the noticed
    exit (no reuse recorded) does not void the binding, while a reuse
    recorded at or after the admission voids it. A retained row that an
    exec record voids still reads `use_before_admission` even when its
    admission provably predates the row: only exit-miss rows carry the
    post-admission wording, and `use_before_admission` is the general
    fail-safe label for every other unbound row except lifecycle-loss
    rows (which read `loss` above; exec-voids are never relabeled as
    exits).
  - `pending_first_use` (native lane, transient): a `CALLER_USE` row of
    this caller's pid on this module is read but undecided — its
    lifecycle and health horizons have not arrived yet, so the edge may
    already have been used. While the row waits, the edge reads
    `unknown` (`activity unknown`, `entries ?`) on the dashboard and in
    mid-run `edge_observed` records, and the watch's proven-clean
    instant is not extended over it. Once the row binds the edge reads
    `counted` (since v0.3.0 the native lane counts every bound row), or
    the unbound reason when it does not; the staged watch resumes when
    the row binds elsewhere. The finish flush
    decides every row, so the `-o` snapshot and the final sweep never
    carry this reason.
  A zero reads `observed` only under `watched_no_use` or a loss-free
  `counted`. Positive coverage (`counted` entries, `witnessed`) is
  monotonic history: it survives loss, caller retirement, and module
  unload. A global health regression (a native identity, pair, or
  usage evidence counter rising) demotes every `watched_no_use`
  interval that reaches past the last clean read before the rise to
  `unknown`/`loss`, and is recorded as a `usage coverage health
  regression` gap. The demoted interval stays demoted; a new interval
  may start only from the read that detected the rise. The demotion is
  conservative: it also demotes edges whose watched interval had
  already ended (retired callers, unloaded modules) before the
  regression, because the failure cannot be localized in time per
  edge; only an interval frozen at capture stop before the rise
  stands. In system scope, lost lifecycle evidence (DISCOVERY ring
  loss, a malformed lifecycle record, a failed discovery read: a lost
  exec or exit of any caller) demotes the same way, under a `native capture lifecycle
  evidence lost` gap, and is sticky: no watch starts again in that
  capture. A lifecycle loss is dated at the earliest instant it can
  date from: a ring-loss rise at the last health read that saw the
  counter lower; a record that failed to decode or decoded malformed
  (it carries no instant and may have waited in the ring) at the start
  of the last discovery read proven to drain the ring before it. Coverage notes that cannot apply are gaps, once per (caller,
  module): `usage coverage without mapping evidence` (no such edge)
  and `coverage for an unadmitted module` (a counting or watch note
  for a module not `admitted`; its usage stays unknown). `observation.usage_feed` is
  a derived summary: true iff at least one edge holds non-`unknown`
  coverage.
- `observation.semantic_capture` (additive): the Detailed lane's
  sanitized summary, counts only —
  `{status, admitted_endpoints, refused_endpoints, continuity_cuts,
  unrouted_returns, events_lost, length_insert_failures,
  length_stash_mismatches, hook_misses, continued_across_misses,
  stop_quiescence, final_drain}`.
  `status` is `disabled` (no manifests, no lane), `active`,
  `partial` (live with refused endpoints, declared loss, or
  `events_lost` above zero), `unavailable` (startup failed) or
  `stopped` (after the terminal sequence).
  `admitted_endpoints`/`refused_endpoints` count required
  endpoints; `continuity_cuts` counts actual successful physical-cut
  advances; `unrouted_returns` counts records the terminal drain
  consumed that H0 never routed; `events_lost` counts EVENTS
  records the kernel refused while the ring was full (the `lost`
  term on the stop line; disjoint from `unrouted_returns`, never
  double counted with it). While the `native capture events loss
  unknown` gap is present, `events_lost` may undercount; the kernel
  counter is cumulative, so the next good read restores the exact
  total. `hook_misses` counts the runs of the mapping and
  program-change hooks the kernel skipped because the same hook was
  already running on that CPU;
  `continued_across_misses` counts the observations of a load kept
  across such misses, whose reload cannot be excluded.
  `length_insert_failures`/`length_stash_mismatches` count
  length-stash retention losses under `--key-sizes` (a full stash
  map, a stale row deleted instead of trusted); both stay zero
  without the flag. While the `key sizes loss unknown` gap is
  present, they may undercount; the kernel counters are
  cumulative, so the next good read restores the exact totals.
  `stop_quiescence` is `not_requested`,
  `quiesced` or `unproven`; `final_drain` is null before stop,
  then whether the terminal drain ran clean: both owned cursors
  drained exactly to the proven Q with no post-Q writer and no
  declared terminal loss (it scopes to the terminal drain only and
  does not cover `events_lost`, which is reported separately). The
  summary grants no semantic permission; per-provider and per-edge
  gaps stay authoritative.
- `observation.native_witnesses` (Task 6 C4): the native caller binder's
  census, every witness row once: `{rows, bound, unbound, pending,
  integrity, unbound_reasons, placement, unbound_images,
  unbound_images_saturated, identity_unavailable,
  identity_budget_exhausted}`. All zero in the scan lane.
  The unbound ratio is `unbound / rows`. `unbound_images` counts
  distinct unidentified caller images run-wide (the union of
  committed single-module inserts, so an image calling two modules
  counts once); `unbound_images_saturated` (bound 16384, LIM-1, never
  lowered) marks it a lower bound. `identity_unavailable` counts
  COOKIE_CTL identity refusals latched from witness health — caller
  images that never got an identity and are missing from
  `unbound_images`; `identity_budget_exhausted` says the ticket
  budget spent itself. Counts reconcile per row:
  `rows = bound + unbound + pending`; every decided row lands in exactly
  one of `placement.{edge, module, ambiguous, unresolved}` (a caller edge
  witnessed; one module's `unbound_use`; an endpoint shared by several
  admitted modules with no single carrier; an endpoint that names no
  registered module), so `bound + unbound` equals their sum, and
  `placement.module` equals the sum of `modules[].unbound_use.rows`.
  The census and the module sums differ by design: a bound row without
  a mapping edge is module-level (`no_mapping_edge`, a reason the census
  does not carry), and an unbound row on a shared or unresolved endpoint
  is in no module. A row binds to a caller incarnation only
  when a task-cookie query through the incarnation's held pidfd
  answers the row's own ticket in the row's own capture domain (equal
  ticket values of two loaded objects never join), BPF hook stamps and
  admission stamps share a comparable clock (the first live binding's
  ordering checks are meaningless otherwise), the row was recorded
  at or after the incarnation's admission, no exec of that process and
  no lifecycle-record loss was seen since the admission, and no other
  image of the ticket competes; the decision waits for a complete
  lifecycle drain and a readable health read that both started after
  the row's read finished (`pending` counts rows still waiting). "After"
  is decided on the capture facade's monotonic stamps, never on the
  order batches are staged, and per capture domain: a drain that stopped
  at a reserved-but-uncommitted ring head covers nothing. Exec coverage
  begins when a capture's lifecycle tracepoint is attached; an
  incarnation admitted before that instant may have exec'd unrecorded,
  so its rows wait for the first scan pass that started after coverage
  began and binds only if that pass finds the same pidfd generation,
  start time and executable identity (otherwise, or if the capture ends
  first, `exec_coverage_gap`). Named boundary: a re-exec of the same
  binary before coverage began changes none of those, so it stays the
  same incarnation (the scan lane treats it the same way); execs after
  coverage began split by exec sequence. A bound image is exact and
  later rows of it bind at once, also after the caller exited. A later
  exec sequence of a bound ticket (or a changed leader ticket) under the
  held pidfd retires the incarnation (`exec_retired`) and admits its
  successor. `unbound_reasons` codes: `no_live_caller` (nothing held the
  tgid when the row was read: the process exited before the poll or
  was never admitted),
  `caller_exited` (it exited during the query), `cookie_unavailable`,
  `cookie_mismatch` (another ticket or none: pid reuse, a nonleader
  exec), `before_admission`, `exec_after_admission`, `lifecycle_loss`,
  `clocks_incomparable` (a live cookie answer matched, but BPF hook
  stamps and admission stamps may not share a clock, so the first
  binding's ordering cannot be proven), `exec_ambiguous`,
  `exec_transition` (the row proved an exec; the
  successor was admitted after it), `exec_coverage_gap` (the
  incarnation predates exec coverage and no later scan pass
  revalidated it), `evidence_incomplete` (the capture
  ended before the row's horizon), `capacity` (a binder table bound).
  `integrity` counts rows that failed validation; each read with any
  records a `native witness rows failed validation` gap, and rows whose
  endpoint names no admitted module record a `native witness without a
  module` gap. Binding never claims the exact-image contract: the
  current exec sequence is never read from userspace, so
  `callers[].image.authority` stays `scan_pinned`.
- `edges[].semantics` (S1): the per-edge semantic summary label —
  `observed` iff the edge holds at least one mechanism or operation
  claim, otherwise the reason no claim exists:
  `unknown (semantic capture withheld)` (no semantic feed ever
  observed this edge — the scan lane alone), `unknown
  (unauthoritative module)`, `unknown (ambiguous descriptor)`
  (aliased/ambiguous producing descriptors),
  `unknown (count-only slot)` (count-only or unrecognized producing
  slots), `unknown (no operation evidence)` (an authorized feed
  observed only lifecycle traffic, failed `Init`s, or orphan calls
  that establish no claim), `unknown (same-file double-load)`
  (scan evidence shows the object loaded twice in the caller's
  process — duplicate executable file-offset coverage — so no
  observed call can attribute to one instance and every call voids;
  the `same-file double-load detected` gap names the edge), or
  `unknown (per-edge summary withheld; see semantic children)`
  (claimed semantic children hold this edge's rows, so no per-edge
  summary is attempted — read the children instead).
  Unsupported or ambiguous semantics render `unknown`, never
  invented.
- `edges[].mechanisms` (S1, `null` when no mechanism was
  attributed): one row per attributed mechanism id, sorted by id,
  each with exactly these keys: `mechanism` (the verbatim `u64` id —
  vendor ids survive unchanged), `mechanism_hex` (`0x…`), `name`
  (the registered `CKM_*` name, or `null` for vendor/unregistered
  ids — never guessed), `operations` (sorted operation categories
  this id was seen initializing, from the `*Init` function names:
  `sign`, `encrypt`, …, `message_sign`, …, `generate_key`, …),
  `calls` (API calls attributed to this id), `errors` (attributed
  calls with `rv != CKR_OK`), `last_seen_ns` (last attributed call),
  and `evidence` with `functions` (sorted verbatim function names
  that established claims here), `returns` (sorted `{rv, rv_hex,
  name}` rows — `name` is the registered `CKR_*` name or `null`),
  and `truncated` (true when a provenance set hit its bound and
  stopped growing). A mechanism label never implies more than the
  label: `CKM_AES_GCM` carries no key size, `CKM_RSA_PKCS_PSS`
  carries no size or parameters, `CKM_ECDSA` carries no curve —
  there are no size/curve/parameter keys in S1 output.
- `edges[].operations` (S1, `null` when the edge holds no claims):
  the per-edge operation aggregates with exactly these keys:
  `calls` (authorized calls with semantic content),
  `started` (`*Init`-created operations plus completed-direct
  calls — an OK `*Init` with an unreadable mechanism still creates
  its operation with the mechanism unknown, contributing no
  `mechanisms` row), `completed`/`cancelled`/`failed`/`unknown` (explicit end
  states — completed ⟺ ended by an `OK` return; cancelled ⟺ ended
  by cancel, replacement, or scope end; failed ⟺ ended by an error
  return; unknown ⟺ invalidated by loss, retirement, or a
  contradicted model — never silently completed, never silently
  dropped), `orphans` (calls/completions unattributable to a
  tracked operation — unknown-origin evidence, never invented
  joins), `dropped` (keys refused past the per-edge bounds),
  `last_seen_ns`, `active` (live machines as sorted
  `{category, state, count}` rows; `state` is `initialized` or
  `in_progress`), and `evidence` (small ambiguity counters:
  `state_reconciliations`, `session_cancel_ambiguities`,
  `session_cancel_unknown_flags`, `operation_state_imports`,
  `auth_state_ambiguities`, `semantic_capture_failures`,
  `async_duplicates`, `async_evictions`, `unmatched_closes`).
  API-call counts and operation counts are separate counters: a
  retry loop is N calls, one operation. "Right now" stays three
  distinct facts — recent call (`entries.last_seen_ns`), operation
  initialized (`operations.active`), API call in flight
  (`entries.in_flight`) — never merged. Raw session handles are
  never serialized; only per-edge aggregates leave the reducer.
  Completions apply on the completing session only, so a
  cross-session async completion orphans rather than joining
  across sessions; fork-inherited sessions read as
  unknown-origin on the child's edge. Capture-loss boundaries,
  retired edges, uncertain mappings, and same-file double-load
  detection end affected operations as `unknown` (the
  `semantic capture loss` gap names pass-wide loss; the
  `same-file double-load detected` gap names double-loaded edges);
  per-edge bound overflows refuse with `dropped` plus the
  budget `refused` counter, never by evicting retained facts
  (async pending/detached records are the one oldest-evicted
  exception, counted in `async_evictions`).
- `gaps[]`: every explicit coverage loss — unadmitted members,
  unreadable pids, deferred scans, unknown identities — with subject
  and reason. Past the deep-scan cap, a pass records `discovery capped`
  only when something stayed unexamined: "`N` processes in scope; `D`
  deep-scanned by provider rarity (limit `L`); `M` attributed to
  pinned provider objects by exact maps identity; `U` processes map
  `K` shared objects no deep scan examined and may use undiscovered
  providers" (plus how many processes had no maps snapshot). When
  nothing stayed unexamined and nothing was lost, the same subject
  reads "attribution complete: …" instead — a note, not a loss.
  `maps attribution` gaps count attribution losses by category
  (`generation_changed`, `exec_changed`, `confirm_unreadable`,
  `deleted_mapping`, `object_changed`, `key_rejected`,
  `inode_not_unique`, `budget`, `identity_mismatch` — a range at the
  key is another file —, `map_files_unavailable` — the proof could not
  be read for lack of privilege —, `mapping_changed` — a range read
  inside the confirmation's pin was no longer one mapping when its
  `map_files` entry was read, an unmap or remap during the read —,
  `overlay_kernel_unavailable` — the key needs the kernel proof
  (overlayfs or an unproven filesystem) and no kernel proof covered
  it, so no userspace fallback) and name a matched caller that also
  maps shared objects no deep scan examined. A shared object counts as
  examined only where a complete deep scan's own maps read opened it
  and found no provider, and the other process's executable ranges are
  proven,
  the same way, to be that file. An object whose sweep matching was
  refused (non-unique inodes; only where a process past the cap maps
  it) or dropped (it changed after the confirmation reads) is a gap
  under its path, as is a mapping on overlayfs (or an unproven
  filesystem) the kernel witness could not prove is the held file:
  reason `original_file_unproven` with one of four fixed causes (the
  witness proved another file, the witness query budget was exhausted,
  the witness was unavailable, the anchor binding failed). The
  unavailable cause appends the failed stage in plain words after the
  fixed `original_file_unproven: kernel witness unavailable` prefix. Admission
  failures record one `caller admission failed` gap per pass and kind:
  a single failure keeps its pid and exact reason; several aggregate
  with a count (`N admissions refused this pass: caller budget
  exhausted…` with the budget, or `N pids could not be admitted this
  pass; first: pid P: …`). Absence from the document is never evidence of
  absence; `gaps_suppressed` counts gaps dropped past the bound.
  A gap is published once per run: a gap identical to one already
  published (every published field equal: `caller`, `module`, `pid`,
  `subject`, `reason`, `budget`; gaps carry no time or pass-specific
  field) is not added again. `repeats` (integer >= 1, additive within
  v1) counts the recordings of identical published fields, 1 for a gap seen
  once. A condition whose published text is identical on every pass is
  one entry with `repeats` equal to the passes; one whose text changes
  (an aggregate carrying a per-pass count, "N admissions refused this
  pass") is a distinct gap each time, and different underlying objects
  with identical published fields (for example "module capacity
  exhausted" for several refused modules) share one entry whose
  `repeats` counts all of their recordings. Repeats consume no `--max-gaps` budget and are never
  `gaps_suppressed`; only distinct gaps past the bound are, and each
  distinct suppressed gap counts once however often it recurs. The
  registry remembers up to 4096 suppressed gaps for this (64-bit
  keyed-hash fingerprints of the identity fields); past that, a
  recurrence of an unremembered suppressed gap counts again, so
  `gaps_suppressed` can then over-count. It under-counts only on a
  64-bit fingerprint collision (about 2^-40 likely). Gaps
  about a module absent from the registry name its key (device and inode,
  or path) in the `reason`, so different modules stay distinct gaps. The first
  occurrence keeps its position in `gaps[]`.
  Repeated scan work-ceiling stops project to the single finite
  reason `scan budget exhausted` (the exact bare wording, the
  exact producer-owned scan-refusal wrappings and the pin-time
  mount-table wrapping alike, whatever subject filed them): one pass's allowance tripped mid-scan, true per event
  even when a resumed pass completes the work afterward.
  Producer-unrelated text that merely contains the stop sentence
  (such as a module pathname inside a diagnosis) never projects.
  Every trip keeps its own `gaps[]` record with its attribution and
  `repeats`; the snapshot text folds same-subject rows into one
  counted line (`gap [subject] scan budget exhausted (N times)`)
  at the first row's position, with the exact summed total, so a
  slow host that files one trip per pass per caller reads as one
  line instead of dozens. A lone trip renders bare. Concise text
  reads protected rows first — the run-wide count-explaining
  subjects (such as `inventory capture failed`), the terminal
  `scan_in_progress` row and `scan resume history full` — and never
  folds them under the cap. Every other row treats the folded
  ceiling rows as anchors: each ordinary group reads in the interval
  between anchors that holds its first row and is ranked only within
  that interval, and one cap covers the merged lines. The dashboard
  lists the renamed rows unfolded (its per-row navigation keeps each
  trip's attribution).
  A gap that records a budget refusal carries `budget` with the
  `resource`, its `limit`, and the `requested` occupancy; every other
  gap carries `budget: null`. Run-lifetime admission refusals name the
  `inventory_endpoints` or `inventory_attach_modules` resource.
- `budgets`: every budgeted resource with its own limit, occupancy
  source, and loss counter — `callers` (additive within v1:
  `retired` counts proven-ended caller rows removed after rendering;
  `retired_with_calls` (v0.7.2) counts those that folded attributed
  calls; `occupied` is the retained census, so `occupied + retired`
  is every caller incarnation the capture ever admitted), `modules`
  (physical module instances), `edges` (caller relationships;
  additive within v1, v0.7.2: `folded`/`folded_entries` count the
  edge rows and entries folded into the departed aggregate),
  `endpoints` (the
  retained attach-endpoint census: the sum of admitted per-module
  endpoint counts), `inventory_endpoints` (additive within v1:
  `{limit, occupied}` — the run's Inventory attach set, whose
  capture-lifetime endpoint budget the admission verdicts are judged
  against (`--max-endpoints`, default 32768), and the endpoints it holds;
  the limit is separate from the summed per-module endpoint census.
  IDs are never reused, so
  occupancy only grows, and its refusals are the
  `inventory_endpoints`/`inventory_attach_modules` budget gaps;
  `refused` counts per-pass module refusals on that budget, so one
  module refused on every pass counts once per pass),
  `inventory_attach_modules` (additive within v1: `{limit, occupied,
  refused}` — the attach set's module records, capped at its endpoint
  budget, with per-pass refusals on that cap),
  `counters` (per-edge entry counts: the `cap`
  plus `observed_edges` and `saturated_edges`), `semantic_state`
  (`limit`, `occupied`, `status`, `unknown_edges`, and `refused`;
  `status` is `withheld` while no edge holds semantic state — the
  scan lane alone, where `occupied` is 0 and every edge reads
  `unknown (semantic capture withheld)` — and `observed` once the
  feed materializes any, including claims since folded into
  `departed_use`; `unknown_edges` counts the edges
  lacking semantic claims; `refused` counts semantic keys refused
  past budget — materializations past `limit` (each also a named
  budget gap) plus per-edge keys past the S1 bounds),
  and `retained_history` (`limit`, `retained`, `suppressed` — the gap
  retention cap and its eviction marker; `limit` is the `--max-gaps`
  bound, 8192 unless the operator overrode it), and
  `native_preadmission` (additive within v1; `null` in the scan lane:
  `{limit, occupied, refused, pruned}` — the native lane's unbound use
  rows held per (pid, module) until their caller's admission;
  `pruned` counts pairs dropped because their process exited or the pid
  now names a process with another start time, and `refused` counts
  the (pid, module) notes refused once pruning could not make room, which also records the gap
  `native pre-admission rows past their bound` and degrades every
  watched caller's scope). Refusal never erases
  retained evidence: over-budget members are dropped with a named
  gap while catalog entries and previously observed use stay.
- `object_observations` (additive within v1): the frozen H9
  key-operation section (`version` 1), rendered from the
  `inventory-v1-object-observations` schema only. `status` is
  `populated`, `partial`, `stale`, or `unavailable`; `reason` is the
  finite machine reason (`none` only when populated). In v0.5.0 no
  journal producer is linked, so the section reads `unavailable`
  with `journal_unavailable` (no key-operation feed exists; S1
  mechanisms and API results are unaffected), and the lane records
  one `joint_journal_unavailable` gap. `bootstrap_unavailable` keeps
  its 0.6.0 meaning (journal linked, no birth yet).
  `live_joint_feed_absent` names retained folded-Joint evidence
  (rows, objects, sessions or counts) with no live Joint feed: the
  section is `partial`, never `unavailable`, and text renders the
  retained rows beside a one-line coverage note, like JSON.
- `excluded_modules`, `unmatched_excludes` (additive within v1):
  present only when `--exclude-module` is passed. `excluded_modules`
  lists one row per distinct excluded file (`path`, `dev`, `ino`,
  `processes`); `unmatched_excludes` lists the inputs that matched no
  mapped file. A declared operator choice, never a gap or a loss.
- `unmatched_forwarding`: no longer written, since `--forwarding-module`
  has no effect. Documents from earlier versions may carry it.
- `unmatched_modules` (additive within v1): present only when
  `--module` is passed and at least one input matched no mapped file.
  Lists those inputs in operator order. A declared operator choice,
  never a gap or a loss.
- `joint_audit_subjects` (additive within v1): audit-subject
  telemetry, present only when the run observed a staging mark, an
  ingested-quantum audit or an audit refusal. `{marks, audits,
  refusals_before_first_rearm, refusals_after_first_rearm}` count
  staging marks committed, audits run, and audit refusals split by
  whether a running re-arm had happened yet. Counts only, never
  authority; the verbose text carries the same counts on the
  `joint audit subjects:` stderr line.

## Semantic instances (additive within v1)

`instances[]` contains `{id, caller, module, state, reason, first_seen_ns,
last_seen_ns}`. Capture-local IDs are `iN`, referencing this document's `cN`
and `mN`. `state` is `observed`, `uncertain` or `retired`; `reason` is null or
a finite code below. Rows are sorted by instance ID, retained after retirement,
and IDs are never reused. These references disclose no router ID, native
domain, task cookie, exec ID, address, session, slot or async handle.

`semantic_edges[]` has one row per registered instance, including instances
with no calls, sorted by instance ID:

- `caller`, `module`, `instance`: references resolving in this snapshot.
- `entries`: exactly `{unit:"api_entries", count:null,
  observation:"unavailable"}`. Only physical `edges[].entries` counts
  Inventory entries; no count is copied, divided or rolled up into a child.
- `api_returns`: `{unit:"api_returns", count:null|u64, saturated:bool,
  historical_only_returns:u64}`. The count is null before the first admitted
  return, then an observed lower bound, including proven late returns.
  It does not count successful operations. Saturation is explicit.
- `semantics`, `mechanisms`, `operations`: the existing S1 shapes above.
  No-call rows have an unknown label and null mechanism/operation details,
  rather than observed zeroes. `operations.calls` counts reducer-admitted
  API observations; outcomes count operations. Historical-only returns do not
  update the current operation machine. A retry, Update or pending return does
  not imply completion.
- `coverage`: `{lossy:bool, reasons:[finite_code,...]}`, with sorted,
  duplicate-free reasons. Historical positive aggregates survive loss with
  this sticky disclosure. The new semantic loss path does not alter physical
  entry totals or their coverage.

Finite reasons are `no_calls`, `instance_unproven`,
`provider_instance_unproven`, `caller_unbound`, `unauthorized`,
`ambiguous_descriptor`, `count_only`, `semantic_loss`,
`before_semantic_boundary`, `out_of_order_return`, `instance_retired`,
`image_retired`, `task_retired`, `capture_stopped`, `instance_capacity`,
`semantic_state_capacity`, `negative_state_capacity`, `authority_exhausted`.

Additive budgets are:

- `callers.retired`: proven-ended caller-incarnation rows retired into the
  counted aggregate after a presentation rendered them (see `callers[]`).
- `callers.retired_with_calls` (v0.7.2): of those, rows that folded
  attributed calls into `modules[].departed_use`, counted once per
  caller. The remainder exited without attributed calls.
- `callers.late_refused`: late mapping notes refused for a retired caller
  incarnation. Counted, never merged into a fresh `callers[]` row; the
  refusal is retained as bounded caller-ID ranges, so a long capture still
  refuses every retired ID exactly without one entry per retired caller.
- `edges.folded`, `edges.folded_entries` (v0.7.2): edge rows folded
  into the departed aggregate and their summed entry counts. A
  streamed edge missing from the final snapshot is folded, never
  lost, exactly when these count it.
- `instances.folded` (v0.7.2): instance rows folded into the
  departed aggregate.
- `departed_use` (v0.7.2): `{mech_overflow, identities_dropped}` —
  run-wide departed-fold overflow totals (the per-module rows carry
  the detail).
- `native_departed`: `{pair_dropped_rows, pair_dropped_base,
  pair_prune_overflow, pair_fold_memory_overflow, exec_prune_overflow}` —
  departed native retention accounting. `pair_dropped_rows`/`pair_dropped_base`
  are the exact aggregate of dropped witness-pair rows whose base passed the
  180 s grace and left `pair_targets`, and of their absolute counted bases
  (folded per domain and object class). `pair_prune_overflow` counts the rows
  folded into that aggregate past the exact per-pair revival-tombstone bound or
  past its keep window (two prune graces past pruning); each
  row is counted once and its base is still in the aggregate. A revival past
  a remembered bound-fold files a disclosed gap over the window past the
  folded base and rebases past the current absolute instead of re-crediting;
  a revival past an age-folded gone task still restarts from zero.
  `pair_fold_memory_overflow` counts remembered folds dropped past their
  own bound; each one latches its exact evicted pair, and only that
  pair's own revival-shaped staging with no fold memory files the
  same disclosed gap over the outer-bound window instead of
  re-crediting, consuming the latch so later growth stages — lost
  fold memory never becomes positive attribution. Past the prune
  bound a second exact tier covers further evictions the same way;
  past both tiers the class is poisoned instead, so every
  revival-shaped first staging there gaps without consuming.
  The poison set grows per distinct evicted class past both tiers
  with no pre-cap; its keyspace has no tight product bound
  (domains mint unbounded), so the census models the
  single-domain worst case of every attach object poisoned.
  `exec_prune_overflow` counts
  pruned EXEC stashes discarded past their tombstone bound; the domain
  latches EXEC loss and late rows there read `exec_record_lost`. EXEC
  tombstones expire by domain after its next completed witness sweep (a
  row that still needs one keeps it until it decides), and both departed
  tombstone maps are dropped when their capture domain finishes.
- `instances`: `{limit, occupied, refused}` for lifetime retained records,
  including retired records (default limit 4096).
- `instance_semantic_state`: `{limit, occupied, unknown_edges, refused,
  shared_limit, shared_occupied}`. No-call registration allocates no reducer.
  `limit` is the lesser of the instance and existing semantic-state limits;
  `shared_*` accounts for legacy plus instance reducers under the existing
  `max_semantic_states`. Existing `semantic_state` keeps its physical-edge
  meaning. `unknown_edges` here counts only new semantic edges.
- `instance_negative_state`: `{limit, occupied, refused, exhausted}` for one
  bounded ledger shared by domain/task/image/module/exact loss and retirement
  scopes (default limit 4096). Existing scopes coalesce without eviction.
  `refused` counts unretained inputs, not distinct keys. The first distinct
  scope past capacity permanently sets `exhausted`, invalidates current
  instance operations and refuses new registrations/reductions, preserving
  physical counts, history and admitted late API-return evidence.
- `instance_semantic_resources`: `{limit_bytes, charged_bytes,
  peak_charged_bytes, refused, occupancy}` for the single allocation-charge
  pool shared by legacy physical-edge and instance S1 reducers. The default
  limit is 64 MiB, including a permanently charged 1 MiB transition-scratch
  reservation even when no reducer exists. Charges reserve conservative
  allocation envelopes before growth; retained reducer bases and historical
  provenance remain charged after live state is invalidated. `charged_bytes`
  is current ownership, `peak_charged_bytes` includes temporary reservations,
  and `refused` counts rejected reservations. These are not RSS measurements
  or an allocator-independent process-memory guarantee.
  `occupancy` contains current aggregate counts: `open_bindings`,
  `active_machines`, `pending_calls`, `detached_calls`, `mechanisms`,
  `operation_categories`, `provenance_functions`, `provenance_function_bytes`,
  `provenance_function_capacity_bytes`, `provenance_returns`,
  `async_function_bytes`, `async_function_capacity_bytes`, `origin_vectors`,
  `origin_elements`, and `origin_capacity_elements`. Length and reserved
  capacity are separate; no handles, function strings or return values are
  exposed by this census. Counts are collected once into the immutable
  presentation and reused by JSON, JSONL and terminal views. P6 physical
  comparison does not compare these additive semantic resource fields.

The H2 implementation supplies sealed consumers and this projection. Production
activation remains H3: its sole proof-consuming adapter must establish the
original input order and fresh continuity, fence unpublished calls after real
physical uncertainty, and qualify the final unpublished-batch and emitter
costs alongside the enforced reducer allocation pool. A remapped
physical edge or a newer ordinal alone does not prove semantic recovery.
Empty arrays in current production captures do not prove absence of instances
or complete semantic coverage. No object authority is added.

## Reload disclosure (additive within v1)

When the Detailed lane observes a provider file's continuity break and
rejoin without an observed unload — a reload it cannot exclude — the
capture discloses it under the top-level `instance_reload_not_excluded`
object. The key is absent when the capture produced no disclosure
(never null):

- `continued_across_global`, `joined_across_global`: capture-monotonic
  saturating router totals, snapshotted at the terminal projection.
  Exact even when `identities` is partial or empty.
- `identities`: one entry per affected registry module, sorted by
  numeric module order, each with the disclosed instance references in
  numeric instance order:
  `{"module": "mN", "instances": ["iN", ...]}`. Entries that share a
  module merge into one entry with the sorted union of instances.

An empty `identities` list with nonzero counts means the router
observed continuations that project to no nameable identity: mint
exhaustion, an identity whose every router ID is unregistered, or
identities shed past the ledger cap. The counts stay exact in each
case. Router IDs that never registered (refused or unconverted
coverages) are omitted from their identity, and identities with
nothing nameable are dropped. Registration refusals are disclosed
under the existing `instance semantics refused` gap, conversion
refusals under `semantic input refused`, and ledger-cap shed under
`reload disclosure identities shed`. Like `instances[]`, these
references disclose no router ID, native domain, task cookie, exec
ID, address, session, slot or async handle.

## Object observations (additive within v1)

The additive `object_observations` section carries capture-local object
activity and limited metadata observed from application calls: session
rows, object views with requested/established metadata, proved-key
operation aggregates and unknown-key summaries. The frozen consumer
contracts are
[inventory-v1-object-observations.schema.json](inventory-v1-object-observations.schema.json)
(section version 1),
[inventory-v1-object-observations-v2.schema.json](inventory-v1-object-observations-v2.schema.json)
(section version 2) and
[inventory-v1-object-observations-v3.schema.json](inventory-v1-object-observations-v3.schema.json)
(section version 3),
[inventory-v1-object-observations-v4.schema.json](inventory-v1-object-observations-v4.schema.json)
(section version 4),
[inventory-v1-object-observations-v5.schema.json](inventory-v1-object-observations-v5.schema.json)
(section version 5) and
[inventory-v1-object-observations-v6.schema.json](inventory-v1-object-observations-v6.schema.json)
(section version 6) and
[inventory-v1-object-observations-v7.schema.json](inventory-v1-object-observations-v7.schema.json)
(section version 7) and
[inventory-v1-object-observations-v9.schema.json](inventory-v1-object-observations-v9.schema.json)
(section version 9; version 8 is taken by the separate Task 7
provider section under the shared allocator); consumers must reject
unknown section versions, never guess. JSON, JSONL and the dashboard render from this one
immutable projection. While H9 delivery stays gated, production
captures carry `status: "unavailable"` with a finite `reason` and
empty rows; unavailable/partial/stale name object authority only and
never imply S1 loss.

- `version` follows the content: 9 iff v9 content is present —
  any unknown row with a non-empty `mechanisms` breakdown or naming
  `same_thread_nested`, or a v9-only gap (the
  `unknown_mechanism_rows_refused` gap, or a model gap naming
  `same_thread_nested`) — else 7 iff inferred key content is
  present — any key row whose `inferred_family` or `inferred_size`
  status is not `unknown`, or with any inference completions — else
  6 iff new-site content is present —
  a new-site `metadata_at_use` or object label (`x25519`, `x448`,
  `ed25519`, `ed448`, `hkdf_*`, `generic_*`), the HKDF key-type
  scalar (66, requested or established), a 12/48 value length, a
  new curve name, any established field with a non-`query` source,
  any view created from a truncated template, or an
  unsupported-value, unusable-curve or partly-read reason — else 5
  iff PQC
  content is present — a
  PQC `metadata_at_use` or object label, a PQC key-type scalar
  (73, 74 or 75, requested or established), a non-blank
  `parameter_set` field, or a `parameter_set` query other than
  `not_queried` — else 4 iff a key row carries the
  `unknown` metadata label (a proved key with valid attribution and
  no metadata conflict that has no usable label: a first-observed key
  — first seen before attach — or a key created in the window whose
  type/size were never established, such as a keypair template that
  omitted the key type; its identity and counts are proved, no label
  is guessed),
  else 3 iff an `unattributed` counter is present, else 2 iff a KEM
  creation (`encapsulate`, `decapsulate`) or role
  (`encapsulation_key`, `decapsulation_key`) label is present,
  otherwise byte-stable 1. Versions 1, 2, 3, 4, 5, 6 and 7 are
  frozen; version 1 never carries KEM labels and neither 1 nor 2
  carries `unattributed`; versions 4, 5, 6, 7 and 9 always carry
  `unattributed` (possibly empty), and versions 5, 6, 7 and 9 always
  carry the seven-key metadata blocks. Version 9 proved rows always
  carry the inferred keys (like v7), even without inferred content. A feed that fell back or lost
  authority publishes its retained rows as `partial` with the reason
  named and its unproved calls counted in `unattributed[]`
  (`{reason, count}`, finite reasons, frozen order); retained
  folded-Joint evidence with no live Joint feed publishes as
  `partial` with `live_joint_feed_absent`; the section is
  `unavailable` only when no Joint evidence exists at all. `revision` is the
  publication revision. `status` is
  `populated`, `partial`, `stale` or `unavailable`; `reason` is `none`
  only when populated. A stale publication's rows are historical, not
  current authority.
- `sessions[]` (`{session, origin, status}`, sorted by session id) is
  snapshot-only: the event stream carries session lifecycle through
  `object_observed` rows, not a session kind.
- `objects[]` (sorted by object id) holds one view per observed object
  incarnation: `{object, session, origin, creation, birth, lifetime,
  lifetime_reason, attribution, attribution_reason, requested,
  established, queries, label, successful_references,
  successful_key_references, accessing_sessions}`. IDs are
  capture-local monotonic model IDs, never raw handles. `creation` is
  the observed creation family or null; `birth` is the observed call
  interval or null, never physical age. Counters count successful
  references, never distinct keys, completed operations or physical
  token inventory.
- `requested`/`established` each hold the fixed metadata slots —
  six at section versions 1–4 (`class`, `key_type`, `token`,
  `value_len`, `modulus_bits`, `ec_params`), seven at versions 5–6
  (plus `parameter_set`) — every slot `{status, value}` with
  `status` one of `unknown`, `value`, `conflict` or `invalidated`,
  plus `source` at version 6 (`query`, `creation_success` or null:
  how the field was established — a provider attribute-result read
  or a successful creation return promoting its own finite
  template; an established `value` always carries `query` or
  `creation_success`, while requested blocks and every non-`value`
  status carry null), plus `reason` at version 6 (one of four
  closed reasons or null: `template truncated (first 8 attributes
  captured)` on unknown fields never seen on a truncated template,
  `template value outside approved finite set` on kinds seen with an
  unclassifiable value (a value outside the approved finite set, or
  an unavailable, malformed or size-only cell), `curve unusable for
  key type` on a mismatched Edwards/Montgomery curve on a created
  object — or, on a complete `C_CreateObject` or public-half
  `C_GenerateKeyPair` template seen at creation, an unestablished
  one — and `template partly read` on unknown fields never seen
  on a partly-read template; null for every other field, and null
  on every field of a query-only view).
  A `value` carries the accepted numeric code or null: class 0-4,
  key type 0, 1, 2, 3, 4, 16, 31, 64, 65 (66 for HKDF at version 6;
  73, 74, 75 for ML-KEM, ML-DSA, SLH-DSA at versions 5–6; OASIS
  numbers), token 0 or 1, value length 12, 16, 24, 32 or 48 bytes
  (16/24/32 at versions 1–5), modulus bits 1024, 2048, 3072,
  4096 or 8192, the curve name (`secp256r1`, `secp384r1`,
  `secp521r1`, plus `x25519`, `x448`, `ed25519`, `ed448` at
  version 6) or null, and the parameter-set code 1..=12 at
  versions 5–6. Labels are presentation names; JSON carries numeric
  codes. Since version 6, a successful creation return promotes its
  own observed finite template cells to established (requested
  `CKA_TOKEN` still never establishes; unknown/conflict shapes still
  never establish; incomplete triples establish per-field facts but
  still never label); conflicting duplicates stay conflicts, never
  last-writer-wins. A creation template beyond eight slots still
  promotes its observed cells; fields past the observed window stay
  unknown with the truncation reason, kinds seen with an
  unclassifiable value stay unknown with the unsupported reason, and
  nothing is inferred from the unobserved tail. A template the probe
  only partly read still promotes its observed cells; its unseen
  fields stay unknown with the partly-read reason.
- `queries` holds the per-field latest query outcome (`not_queried`,
  `established`, `unavailable`, `size_only`, `unsupported`,
  `malformed`, `excluded`), distinct from current validity, over
  the six metadata fields (seven at section versions 5–6).
- `label` is the combined key label from established facts of the same
  view only (`rsa_1024`, `rsa_2048`, `rsa_3072`, `rsa_4096`,
  `rsa_other`, `aes_128`, `aes_192`, `aes_256`, `aes_other`,
  `ec_p256`, `ec_p384`, `ec_p521`, at section version 5 the
  eighteen PQC labels `ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87`,
  `ml_kem_512`, `ml_kem_768`, `ml_kem_1024` and the twelve
  `slh_dsa_*` sets, and at section version 6 the sixteen new-site
  labels `x25519`, `x448`, `ed25519`, `ed448`, `hkdf_96`,
  `hkdf_128`, `hkdf_192`, `hkdf_256`, `hkdf_384`, `hkdf_other`,
  `generic_96`, `generic_128`, `generic_192`, `generic_256`,
  `generic_384`, `generic_other`) or null. It is withheld when class
  conflicts or an established class is incompatible with the key type
  (AES, generic-secret and HKDF need `secret_key`; RSA, EC, PQC,
  Edwards and Montgomery need `public_key`/`private_key`). An
  Edwards label joins an established ed25519/ed448 curve with the
  `ec_edwards` key type, a Montgomery label an established
  x25519/x448 curve with the `ec_montgomery` key type, from the same
  view; on a created object whose own template was seen, a
  mismatched curve — or, on a complete `C_CreateObject` or
  public-half `C_GenerateKeyPair` template, an unestablished
  curve — stays unlabeled with the curve reason on the curve field
  in JSON and its count in verbose text. A PQC label joins an
  established
  parameter-set code with the established key type from the same
  view; a code alone, a type alone, or a recognized mechanism never
  labels. `unknown` is a key-row label only, never a view label.
  One provenance exception: an RSA private key created by
  `C_GenerateKeyPair` carries its pair-mate public key's established
  size when both handles came from the same successful return
  (CKA_MODULUS_BITS is defined on RSA public keys only, so the
  private size is never read directly). Such a label is recognizable:
  the view's own `established.modulus_bits` stays `unknown` while the
  label names the inherited size. Unpaired keys and failed generations
  stay unlabeled: a valid, unconflicted use rows under `unknown`;
  invalid attribution counts `metadata_unknown` and a conflict
  `metadata_conflicting` in `unknown_key_operations[]`.
- `key_operations[]` (sorted by instance, object, category, role and
  metadata label) holds proved-key aggregate rows
  `{instance, object, category, role, metadata_at_use, unit,
  started, completed, failed, cancelled, unknown, active,
  key_join_lost}`. `instance` joins `instances[]`, falling back to
  the `folded_instances[]` join keys in `modules[].departed_use`
  once the row's instance has folded; `unit` is `operations`, or
  `message_contexts` for `message_*` categories.
  Row equation: `started = completed + failed + cancelled + unknown
  + active + key_join_lost` (before counter saturation). A NULL-buffer
  length query on an output-bearing direct (the two-call
  wrap/encapsulate convention) counts no operation and opens no row:
  only the real call completes. Role rows
  count associations and cannot be summed across roles into a global
  operation denominator. At version 7 each row also carries
  `inferred_family` (the mechanism family observed at use: `rsa`,
  `ec`, `eddsa`, `xeddsa`, `dh`, `secret` and the rest of the finite
  family vocabulary) and `inferred_size` (the size class derived from
  operation lengths, e.g. `RSA 2048 (from signature length)` with
  `size_class` 2048 and `modulus_bytes` 256), each `{status, value
  or detail, completions}` (plus conflict carriers when present)
  with `status` one of `inferred`, `unknown`, `conflicting` or
  `unsupported`. The named unknown/conflict reasons ride `-v` text,
  never this closed shape. Families infer in both capture
  modes; sizes infer only with `--key-sizes` (without the flag every
  `inferred_size` reads `unknown` with reason `size_inference_off`
  and no length word is acquired on any path). A proved completion
  that carried no mechanism at all names its family `unknown` with
  reason `no_mechanism` and counts no family completion. `metadata_at_use` is
  untouched: inference never rewrites it (a 2041-bit RSA key whose
  256-byte signature classifies never reads `rsa_2048` there while
  `inferred_size` carries `size_class` 2048 plus the byte count;
  byte counts outside the tables mask the class and keep the bytes).
  Every `unknown` or
  `conflicting` side names its finite reason; conflicts pin the first
  two disagreeing sides and count the rest. Version 7 adds the
  `corroboration_mismatch` gap reason: the corroborating length
  disagreed with the terminal length, which still classifies
  (versions 1–6 never carry it). Version 7 also adds the
  `wrapped_park_refused` gap reason: an admitted wrapped-material
  park was refused past the park budget (capacity only;
  above-bound lengths park nothing and never count here;
  inference-side; rows intact, coverage populated; versions 1–6
  never carry it). Version 9 adds the `same_thread_nested`
  unknown-key and gap reasons. Key-operation accounting folds
  same-object nesting before rows are built: a nested entry into
  the same provider object on one thread adds no completion, and
  the operation counts once at the outer entry. A call that started
  and ended on one thread strictly inside another open call on the
  same session is classified only when that fold does not cover it:
  the provider object of a slot is unknown, nesting for it is
  untracked, or the overlap is cross-object. Strict overlap between
  a forwarding object and its backend object is one such
  cross-object shape. A same-thread nested call from an application
  signal handler or a provider callback can reach the model too, so
  the issuer is never proven. The inner call's key join is withheld
  under the precise reason and
  its terminal routes to the named unknown row; the nested pair
  alone does not obstruct otherwise provable outer outputs
  (versions 1–7 never carry the reason). Plain AES-KW
  (`CKM_AES_KEY_WRAP`) wrap outputs
  and fresh-view unwrap inputs infer wrapped-key material L−8
  through 8191 material octets (L 8..=8199), about the wrapped
  key. On a proved wrapped-key row a larger observed value
  contributes no new size: it counts its completion, parks
  nothing and forward-fills nothing. The row reports
  `unsupported` with reason `outside_admission_bound` only when
  its prior size state has no stronger size evidence (a weak
  unknown); existing inferred or conflicting size evidence
  remains, as does any stronger unknown, and under `-v` the row
  reads `size unsupported (outside admission bound)` only when
  that reason is set. A later classified size replaces a
  detail-less `unsupported` with its value, except forward-filled
  parks, which still pin. When typed evidence arrives on a row
  already holding a wrapped-vs-wrapped conflict, the typed detail
  becomes the value while the earlier wrapped side stays pinned:
  conflict sides may pair a typed detail with earlier wrapped
  evidence. On a rowless wrap or fresh-view unwrap
  the above-bound observation
  leaves no park and contributes no wrapped-size evidence to the
  subsequent row.
- `unknown_key_operations[]` (sorted by category and reason) holds
  capture-wide unknown-key summaries without `started` (starts are
  never fabricated into the unknown bucket). At version 9 each row
  also carries `mechanisms`: by-number terminal counts per observed
  mechanism id (`{mechanism, terminals}`, sorted by id, no name key
  — names ride `-v` text only). Mechanism-less terminals (orphan
  ends, unreadable ids) keep no entry: the row counters stay exact
  while the breakdown covers mechanism-bearing terminals only.
  Detail past the 8-ids-per-row budget refuses into the
  `unknown_mechanism_rows_refused` gap (versions 1–7 never carry
  it); `-v` names each row's breakdown per row
  (`unknown key row <category>/<reason>: <name> terminals=<n>`).
- `gaps` (`{rows[{subject, reason, repeats}], suppressed}`) and
  `budgets` (`key_rows`/`object_rows`/`unknown_rows` occupancy,
  measured `encoded_bytes`, pool `allocation_refused`/`refusal_reason`)
  mirror the snapshot's loss accounting. Row limits refuse with
  `partial` coverage; history is never evicted.
- Initialization-era boundaries: one qualified successful
  `C_Initialize` on a never-initialized domain mints the first era;
  `ALREADY_INITIALIZED` and errors mint nothing; a genuine second
  success on the live era contradicts (`unseen_finalize`). A birth
  bootstrap alone is not a live era. Honesty limit: a
  finalize+reinitialize pair the capture never saw stays undetectable
  from this rule alone (except when later betrayed by
  `CRYPTOKI_NOT_INITIALIZED` or duplicate-OK contradiction) — modeled
  Initialize handling never claims to detect unseen reinitialization.
  Successful reinitialize through the owning journal/seal (fresh sealed
  `init_era` above the termination fence) is NOT delivered here: the
  ended domain stays ended and later quanta refuse at conversion,
  pending 6.04 sealed era issuance.
- Privacy: no raw handles, pointers, native keys, epochs, PIDs/TIDs,
  address-derived hashes or arbitrary attribute bytes appear anywhere
  in this section. Key values, moduli, EC points, labels, IDs and PINs
  are never read or carried. Initialize arguments (including `pInitArgs`)
  are never read.

## Provider observations (additive within v1)

The additive `provider_observations` section (Task 7 section version
8) carries provider, token and mechanism facts observed from
application `C_GetInfo`, `C_GetTokenInfo` and `C_GetMechanismInfo`
calls. The frozen consumer contract is
[inventory-v1-object-observations-v8.schema.json](inventory-v1-object-observations-v8.schema.json)
(the v8 number comes from the shared section-version allocator;
object-observations versions 1–7 stay frozen); consumers must reject
unknown section versions, never guess. The section is emitted exactly
when Task 7 content is present, in default inventory as well as under
`--key-operations`, and identically with `--key-sizes` on or off.

- `version` is 8. `tokens[]` (sorted by module, caller, slot) holds
  one row per (module, caller incarnation, slot):
  `{module, caller, slot, manufacturer, model, hardware_major,
  hardware_minor, firmware_major, firmware_minor, flags,
  pin_min_len, pin_max_len, completions, changes}`, plus `instance`
  only when the semantic lane proved it (attached, never
  synthesized, never required). Slot ids are per-process: two
  callers' same-slot tokens are separate rows under one (module,
  caller) each.
- `mechanisms[]` (sorted by module, caller, slot, mechanism) holds
  one row per (module, caller incarnation, slot, mechanism):
  `{module, caller, slot, mechanism, min_key_size, max_key_size,
  flags, completions, changes}`, plus `instance` as above. Limit
  numbers are the raw `CK_MECHANISM_INFO` words (bits or bytes,
  mechanism-dependent), never a unit claim. At most 128 rows per
  (module, caller, slot); extras refuse with the
  `mechanism_info_refused` gap counter. Run-wide, at most 4096
  token rows and 32768 mechanism rows; new rows past either
  refuse with the `info_token_rows_refused` /
  `info_mechanism_rows_refused` gap counters while re-polls of
  kept rows still complete. A departed caller's rows fold with
  the `info_token_departed_folded` /
  `info_mechanism_departed_folded` gap counters (row counts only;
  values never merge across callers).
- Repeat rule: last-wins per key. `completions` counts polls;
  `changes` counts value transitions (first observation sets the
  value with `changes: 0`). A different token in the same slot is
  last-wins plus one `changes` bump — never a second entry, never a
  merge. A provider with no completed Task 7 calls has no
  `provider_info` block; "never watched" needs no marker.
- `gaps[]` (`{reason, count}`, fixed reason order, nonzero rows
  only) names section refusals: `info_aliased_endpoint` (an
  endpoint whose slot set is not exactly one info function keeps
  its usage entry), `info_return_deferred` (an EMFILE-deferred info
  return link), `info_return_refused_hazard` (an info return
  refused on a uretprobe-hazardous or unproven kernel — the
  endpoint keeps its usage entry), `info_caller_unavailable`
  (a refused row whose caller identity the return could not
  obtain), `mechanism_info_refused` (the 128-row per-slot cap),
  `info_token_rows_refused` / `info_mechanism_rows_refused`
  (the run-wide row caps), `info_token_departed_folded` /
  `info_mechanism_departed_folded` (departed-caller folding) and
  `info_fact_unavailable` (a valid record whose fact the return
  could not read — one gap per record, no facts published).
- Padded fixed-width strings publish trimmed (trailing spaces and
  NULs removed, truncated at the first embedded NUL; all-spaces
  publishes as the empty string). A non-UTF8 field reads `null`
  with a `<field>_reason` (`non_utf8_bytes`) beside it; the row
  still publishes its numeric fields. Text renders a refused string
  as `?` and escapes controls; JSON keeps raw strings.
- Text: concise gains one provider line per module with completed
  `C_GetInfo` facts — `provider: <description> <library version>
  (cryptoki <cryptoki version>, <manufacturer>)` — and `-v` adds
  per-slot token lines (`token slot <N>: <manufacturer> <model> fw
  <firmware> hw <hardware> pin <min>-<max>`) and per-mechanism
  limit lines (`mechanism 0x<id>[( <name>)] slot <N>: limits
  <min>-<max>, flags 0x<flags>`, raw numbers, never "bits"; a
  known id carries its `CKM_...` name in parentheses, an
  unknown id keeps bare hex, never a guessed name). Token rows
  sort by (slot, caller) and name their caller when the slot is
  shared; mechanism rows sort by (slot, mechanism, caller) and
  name their caller when the (slot, mechanism) pair is shared
  (`(caller cN)`). Rows group by module, token rows before
  mechanism rows; the orders above apply within each module.
- Privacy: no serial number, token label, session count, memory
  size or clock reading key exists anywhere in this section, and no
  other section carries them either. PIN-state flag bits and PIN
  min/max lengths are published policy state, not secrets. No raw
  handles, pointers, PIDs/TIDs or arbitrary bytes appear.

## Caller metadata (additive within v1)

The opt-in source contract uses the one immutable `Presentation`.
Installed two-container/two-pod and migration acceptance remains open.
Metadata contributes no admission, scope, provider identity or counter authority.

The top-level option declaration is
`caller_metadata.mode`: `"none"` (default, explicit off) or `"cgroup"`.
Off omits `callers[].metadata` entirely; omission in an older document
means not recorded. On carries one optional object per caller even
while pending/unknown, with exactly the keys `status`, `reason`,
`revision`, `sample_started_ns`, `sample_ended_ns`, `validity`,
`cgroup`, `container`, `pod`. Top `status` is `pending`, `sampled`,
`unknown`, `stale` or `historical`; `validity` is `endpoint_sample_only`
when a stable endpoint sample backs the row, else null. `revision`,
`sample_started_ns`, `sample_ended_ns` and `cgroup.directory_inode` are
exact decimal strings (values above 2^53 round-trip); unknown values
are null.

`cgroup` carries `status` (`sampled`/`unknown`), `source`
(`retained_proc_cgroup2_directory`), `directory_inode`, `mount_context`
(capture-local `cg<N>`, not portable identity) and finite `reason`.
`container` carries `status` (`hint`/`unknown`), `source`
(`cgroup_path_pattern`), `runtime` (`unknown`/`docker`/`containerd`/
`cri_o`), canonical 64-hex `id` and finite `reason`. `pod` carries
`status`, `source`, canonical 36-character `uid` and finite `reason`.
Finite reasons are `permission_denied`, `identity_unavailable`,
`generation_changed`, `process_exited`, `read_failed`, `malformed`,
`byte_limit`, `row_limit`, `lookup_limit`, `deadline`,
`changed_during_sample`, `hierarchy_unsupported`,
`membership_ambiguous`, `namespace_unresolved`, `unrecognized`,
`ambiguous_pattern`, `refresh_overdue` and `stopped`. Hints are display
context only and never join callers across captures or revise counters.

## Pre-arm interval rows (additive within v1)

`prearm[]` carries one row per `--prearm-module` input, in flag order
(`[]` without the flag). Inventory `modules[]` rows cover mapped
instances only and cannot carry never-mapped watches, so pre-arm rows
live in their own section — stable whether the input ever maps. Each
row is `{path, identity, mapped, watch, attached_at_ns,
unobserved_windows?}`:

- `path` is the operator's spelling (messages and the module path
  only, never identity); `identity` is `{device: {major, minor},
  inode, sha256}` of the retained pin (`sha256` null when unproven).
- `mapped` tells at a glance whether the object was observed mapped
  by a scope member during the capture (any published registry module
  record names it; records are never removed, so unload evidence is
  retained and this stays true after an unload).
- `watch` is `{since_ns, state, until_ns?, ended_by?, changed?}`:
  `state` is exactly `pinned_unarmed`, `armed`, `armed_idle`,
  `unavailable`, or `ended`; `since_ns` is always present (null
  until armed, never pin time); `until_ns`/`ended_by` appear only
  when the end actually happened (`ended_by` is exactly `attached`,
  `scope_end`, `stop`, `object_changed`, `health_loss`, or
  `scope_uncertain`); `changed` is the `{last_ok_ns, detected_ns,
  previous_ino}` uncertainty bracket of a retained-object change.
  `watch` is null only when the input resolved to no retained object
  (defensive: retained pins always resolve).
- `attached_at_ns` is always present: null when assembled with
  nothing attached, otherwise the max over the declared set's real
  attach stamps (only when every member carries one — a subset
  maximum is not declared-set readiness).
- `unobserved_windows` is a list of `{start_ns, end_ns, reason}`
  with `reason` exactly `pre_attach`, `late_discovery`,
  `mapped_unattached`, `health_loss`, or `scope_uncertain`; absent
  means undisclosed (never-mapped pre-arm, unattached modules), and
  an explicitly empty list reads as exact only with a witness-ordering
  or pause-gate proof behind it. Key presence never proves exactness. Inventory emits
  only `pre_attach` and `mapped_unattached` window reasons;
  `late_discovery` is Detailed-only, and `health_loss`/`scope_uncertain`
  appear as `ended_by`, never as window reasons, on this lane.

Never-mapped rule: a pre-armed input no scope member maps carries no
window — its watch speaks. When the declared set never attached, it
ends at the run's end (`scope_end` or `stop`) with no arm instant and
no attach instant; on the
native lane the declared set attaches and arms without any mapping
(`mapped` false, `armed`, `since`/`attached_at` set). Attached modules
without a witness-ordering or pause-gate proof always disclose their
`[scope_start_ns, attached_at_ns]` window with reason `pre_attach`;
inventory has no exactness producer, so a quiet pre-armed interval is
a stated watch interval, not proven-exact coverage. Refusals and
replacement ride the existing gap subjects (`inventory attach set
refused module`, `inventory attach target changed identity`). An input
that cannot be pinned at all (unresolvable locator, unreadable file)
carries no `prearm[]` row — it resolved to no retained object — and
instead publishes one scope-level gap (`subject` `inventory prearm
input unavailable`, `reason` `{operator path}: {pin cause}`) while
sibling inputs pin and report normally.

Declared-set scope: inventory freezes each watch's declared endpoint
set from proved offsets only (no manifest claims), while the Detailed
lane also includes manifest-claimed offsets. The inventory set is
conservative: manifest-only offsets that later attach surface as
`mapped_unattached` windows, never as silent coverage.

Truncation causes: a health-dirty terminal truncates armed watches at
the last proven-clean bound (a counter rise or unreadable health
anywhere in the run truncates even when a later sweep reads clean).
`health_loss` also covers pair-precondition and pair-uncounted
evidence conservatively: those void no-use proof rather than link or
observation health, but they still truncate the watch. `scope_uncertain`
covers any custody loss, including a proven PID-target exit: the exit
itself is proven, but coverage past it is not, so the watch truncates
conservatively instead of riding to the run end.

## Entry totals (additive within v1)

Top-level `layer_totals` (always present) holds the entry totals.
`logical_entries` is every entry at every provider: the sum of
`edges[].entries.count`, of `modules[].departed_use.entries.count` and of
`modules[].unbound_use.entries`. An entry that one provider passes on to
another is an entry at each, and a call a provider makes inside itself is an
entry too, so this can be more than the calls the programs made.
`forwarding_entries` is always 0, kept for readers of earlier documents, and
`made_by_recorded` is `false`: who made a call is not recorded.
`departed_use.entries.logical` equals its `count`, and `.forwarding` is 0.

## Event-log outcome (additive within v1)

A run with `--event-log` adds top-level `event_output`, the event log's
final outcome, settled after the stream's completion tail (so the `-o`
report and `--json` stdout carry the same value). Runs without
`--event-log` omit the field.

```json
"event_output": {"status": "truncated", "lines_lost": 12, "bytes_lost": 2400, "reason": "broken_pipe"}
```

- `status`: `complete` (every line delivered, and for a file stream the
  writer never failed), `truncated` (an `--event-log -` reader was slow
  or closed, so lines shed with counters), or `failed` (the event writer
  failed and retired). `failed` describes the event log only: it can
  accompany a completed capture or a capture that itself failed to
  start or finish, which the report's own status and exit code state.
- `lines_lost` / `bytes_lost`: the stdout lines and line bytes shed,
  the same counters `totals` and `ended` carry as `stdout_lost`; always
  zero for a file stream. The outcome is taken after the stream's last
  line, so it also counts a shed `ended` line, which a reader never
  sees and whose own `stdout_lost` cannot include itself.
- `reason`: `none` for `complete`; `event_log_error` for `failed`;
  otherwise the first shed cause: `broken_pipe`, `slow_reader`,
  `write_error`, `zero_write` or `invalid_descriptor` (`unknown` when
  the cause was not classified).

Counts only: no event content, paths or payload bytes.

## Notes (additive within v1)

Top-level `notes` lists typed rows that record no loss, beside `gaps`; it is
omitted when there are none. A note never counts toward PARTIAL: the coverage
verdict reads only `gaps`, `gaps_suppressed` and the budget refusals. Each
note has the gap fields (`caller`, `module`, `pid`, `subject`, `reason`,
`repeats`) plus `kind`:

- `activation_deferred` / `activation_unsettled`: a scoped native owner
  activation the one-commit-per-transaction gate deferred, or refused for want
  of a settled expected image. While it is pending it is a `gaps` row; once the
  same caller incarnation commits its native owner, the row becomes this note
  (the caller stayed scan-pinned meanwhile, so nothing was missed). A caller
  that never recovers keeps the gap. A later recurrence returns it to `gaps`.
- `member_demoted`: a member that scans after newcomers after repeated budget
  stops. The budget stops keep their own gaps; the note clears once a scan of
  the member completes.
- `fold_deferred_oversized`: a departed caller too costly to fold in one
  window stays in inventory, unfolded, with its evidence.
- `coverage_superseded`: an "attribution complete" row a later pass
  superseded by filing a capped-loss row. The earlier row was true for
  its pass but would falsely claim final completeness beside the loss,
  so it renders here (history kept, verdict withdrawn). Final
  completeness holds only when every observed caller has its edge.
- `refresh_interests_shed`: take-requested refresh interests the queue
  dropped as stale, moved or custody-lost (including queued interests
  dropped at stop). Non-events, not loss: refusals (requeue- or
  ingress-refused) keep the `refresh interests refused` loss gap
  instead. One aggregate note row per capture with the summed total.
- `demand_fallback`: sources that admission on a caller's first call could
  not queue, or handed back to the ordinary pass. A delay, not loss: the
  pass binds them in its own rotation.

`notes_suppressed` (present with `notes`) counts distinct notes dropped past
the `--max-gaps` bound, which notes share with gaps; it is not a loss.

A gap's or note's `caller` names a `callers[]` row or is `null`: a caller that
folded out of `callers[]` keeps its `pid`, never a dangling id. Under the
cgroup scope, membership walks that stop on the shared work limit while decode
cursors are still resuming are counted in one `cgroup membership walk
incomplete` gap until a complete walk follows. Resume cursors and resume
history of member generations a complete walk no longer sees (or a metered
generation proof shows gone) are dropped after each accepted pass. Each generation that loses an
unfinished cursor names it as one counted `member exited before its scan finished` gap (attributed
by pid). Its reason counts the generation's held decode cursors (`D of its T held decode cursors
complete`): objects whose cursors the bounded cache did not hold (evicted under pressure, or never
retained) are not counted, and the reason says so. A member that exits mid-decode never reads as
converged — only its lasting `scan_in_progress` row is gone.

## Example (abridged)

```json
{
  "schema": "p11scope/inventory/v1",
  "scope": "pid:4242",
  "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
  "observation": {"started_ns": 100, "ended_ns": 200, "passes": 1, "usage_feed": false,
                  "native_witnesses": {"rows": 0, "bound": 0, "unbound": 0, "pending": 0,
                                       "integrity": 0, "unbound_reasons": {},
                                       "placement": {"edge": 0, "module": 0,
                                                     "ambiguous": 0, "unresolved": 0},
                                       "unbound_images": 0, "unbound_images_saturated": false,
                                       "identity_unavailable": 0, "identity_budget_exhausted": false}},
  "budgets": {
    "callers": {"limit": 4096, "occupied": 1, "refused": 0, "retired": 0, "late_refused": 0},
    "modules": {"limit": 4096, "occupied": 1, "refused": 0},
    "edges": {"limit": 32768, "occupied": 1, "refused": 0},
    "endpoints": {"limit": 1048576, "occupied": 68, "refused": 0},
    "inventory_endpoints": {"limit": 32768, "occupied": 68, "refused": 0},
    "inventory_attach_modules": {"limit": 32768, "occupied": 1, "refused": 0},
    "counters": {"cap": 18446744073709551615, "observed_edges": 0, "saturated_edges": 0},
    "semantic_state": {"limit": 32768, "occupied": 0, "status": "withheld", "unknown_edges": 1, "refused": 0},
    "retained_history": {"limit": 1024, "retained": 1, "suppressed": 0},
    "native_departed": {"pair_dropped_rows": 0, "pair_dropped_base": 0,
                        "pair_prune_overflow": 0, "pair_fold_memory_overflow": 0,
                        "exec_prune_overflow": 0}
  },
  "callers": [
    {
      "id": "c0", "pid": 4242, "start_time": 987654, "start_time_unit": "clock_ticks_since_boot",
      "incarnation": 0,
      "image": {"authority": "scan_pinned", "task_cookie": null, "exec_id": null,
                "exe": {"dev": 8, "ino": 12345, "mtime_secs": 1700000000, "mtime_nanos": 0, "path": "/tmp/driver"},
                "exec_observed": true},
      "lifecycle": "mapped", "lifecycle_reason": null,
      "first_seen_ns": 110, "last_seen_ns": 190, "retired": false
    }
  ],
  "modules": [
    {
      "id": "m0", "paths": ["/tmp/prov.so"],
      "identity": {"device": {"major": 8, "minor": 1}, "inode": 23456,
                  "sha256": "abc…", "build_id": null, "source": "mountinfo"},
      "admission": {"state": "admitted", "class": "exact", "endpoints": 68, "reasons": [],
                   "note": "scan-only admission: manifest corroboration was not consulted",
                   "history": []},
      "lifecycle": "mapped", "unloaded_observed": false, "unbound_use": null
    }
  ],
  "edges": [
    {
      "caller": "c0", "module": "m0",
      "mapping": {"state": "mapped", "reason": null, "first_seen_ns": 110, "last_seen_ns": 190, "interruptions": 0},
      "entries": {"count": 0, "saturated": false, "cap": 18446744073709551615,
                 "first_seen_ns": null, "last_seen_ns": null, "in_flight": false,
                 "observation": "unknown (usage observation unavailable)",
                 "coverage": {"state": "unknown", "since_ns": null, "until_ns": null, "first_ns": null,
                              "lossy": null, "reason": "scan_only", "detail": null}},
      "semantics": "unknown (semantic capture withheld)",
      "mechanisms": null,
      "operations": null
    }
  ],
  "gaps": [
    {"caller": null, "module": null, "pid": null,
     "subject": "exact image authority unavailable",
     "reason": "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection",
     "budget": null, "repeats": 1}
  ],
  "gaps_suppressed": 0
}
```

An observed edge (S1, abridged to the semantic keys) carries the
label plus the mechanism rows and operation aggregates:

```json
{
  "caller": "c0", "module": "m0",
  "semantics": "observed",
  "mechanisms": [
    {"mechanism": 4225, "mechanism_hex": "0x1081", "name": "CKM_AES_ECB",
     "operations": ["encrypt"], "calls": 3, "errors": 0, "last_seen_ns": 190,
     "evidence": {"functions": ["C_EncryptInit", "C_EncryptUpdate"],
                 "returns": [{"rv": 0, "rv_hex": "0x0", "name": "CKR_OK"}],
                 "truncated": false}}
  ],
  "operations": {
    "calls": 3, "started": 1, "completed": 0, "cancelled": 0,
    "failed": 0, "unknown": 0, "orphans": 0, "dropped": 0,
    "last_seen_ns": 190,
    "active": [{"category": "encrypt", "state": "in_progress", "count": 1}],
    "evidence": {"state_reconciliations": 0, "session_cancel_ambiguities": 0,
               "session_cancel_unknown_flags": 0, "operation_state_imports": 0,
               "auth_state_ambiguities": 0, "semantic_capture_failures": 0,
               "async_duplicates": 0, "async_evictions": 0, "unmatched_closes": 0}
  }
}
```

`caller_metadata` also carries its separate `pending`, `sampled`, `unknown`,
`stale`, `historical` census and exact decimal strings `started`, `discarded`,
`refresh_failures`, `budget_refusals`, `retained_bytes`, `peak_retained_bytes`.
These describe enrichment, not native capture loss or a lossless guarantee.
Off allocates no metadata table and opens no metadata files. Without a genuine native caller-use image binding after coverage starts,
metadata yields `identity_unavailable` (including scan-only captures). The
selected original and full64 image must match the binding and both native
observations before a sample may be committed. This display proof never
upgrades the CallerRecord's admission or image-authority field. Numeric directory identity is currently
withheld as `namespace_unresolved`; lexical hints can still be sampled.
A stale row keeps its sampled components and times, while a failed refresh
clears current claims. Retired rows freeze historical evidence. Samples target
1s refresh within the finite scheduling budget;4096 callers are not promised
one refresh each second. A sample older than10s is stale at frame time.
