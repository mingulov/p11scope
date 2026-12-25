<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# `p11scope/inventory-events/v1`: observation-event stream

Appendable JSONL companions to the [`p11scope/inventory/v1` snapshot](inventory-v1.md):
one JSON object per line, for external observability/monitoring to consume
and forward. Emitted by `p11scope inventory --event-log <f.jsonl|->`
(classic and `--dashboard` paths alike).

Consumers dispatch on the exact per-line `schema` string
(`p11scope/inventory-events/v1`). A new schema id means a new contract.
Within v1, additive evolution only — new optional fields, new `kind`
values behind explicit documentation — never a changed meaning.

## Envelope

Every line carries the same envelope plus its `kind`-specific `event`:

```json
{"schema": "p11scope/inventory-events/v1", "seq": 0, "at_ns": 987654321,
 "kind": "started", "event": {"scope": "pid:4242", "...": "..."}}
```

- `seq`: zero-based per-run sequence. Contiguous across rotations while
  every file is retained; retention evictions account exact seq ranges
  in `retention_evicted` events (see below), never silently. Dropped
  stdout lines keep their consumed seq, so a slow or closed reader
  shows as seq gaps accounted by `stdout_lost`.
- `at_ns`: `CLOCK_MONOTONIC` nanoseconds, the capture clock.
- `kind`: one of the values below.

## Event kinds

- `instance_observed` (additive): the corresponding snapshot `instances[]`
  row verbatim, keyed by capture-local `id` (`iN`).
- `semantic_edge_observed` (additive): the corresponding snapshot
  `semantic_edges[]` row verbatim, keyed by `instance`, referencing the same
  caller/module IDs. `api_returns` and operation outcomes retain their separate
  units; child `entries.count` is null and never copies a physical count.
  No-call rows retain unknown labels and null details. Loss reasons and private
  identity exclusions are defined in [inventory v1](inventory-v1.md#semantic-instances-additive-within-v1).
  Both instance kinds stream change-driven, like `edge_observed`: one
  tracked record per instance with a separate dirty flag per kind; a
  commit writes a record for a row that is new or whose payload differs
  from its last record (a row that changes again while it waits keeps
  its single queue place and emits its current payload). At most 4,096
  records of both kinds together per commit, first in first out; the
  rest wait, counted in that commit's `instance_events_deferred` and
  `semantic_edge_events_deferred` (with `instance_events` and
  `semantic_edge_events` counting the records the commit wrote). The
  exact sweep before `ended` writes every due or evicted row of both
  kinds, then settles all three kinds together: `ended.instance_events`
  and `ended.semantic_edge_events` count the sweep's records,
  `ended.instances_unretained` and `ended.semantic_edges_unretained`
  the rows whose last record retention deleted (0 unless the retention
  cannot hold them; when all three unretained counts are 0, every last
  retained record equals its snapshot row).
  Folded instances (additive within v1, v0.7.2): a streamed instance
  may be absent from the final snapshot `instances[]` and
  `semantic_edges[]` when the departed fold removed it after it
  streamed (every folded instance streamed at least one record of
  each kind: the fold waits for the first records). The streamed keys
  are then a superset of the snapshot, and the missing keys count
  into `budgets.instances.folded`.
  Consumers must therefore compare streamed instance keys as a
  superset of the snapshot, not an equality.

- `object_observed` (additive): one object view as the snapshot
  `objects[]` row verbatim, keyed by capture-local `object`:
  `{revision, row}` plus the additive `version` (the H9 section
  version governing the row's role/creation vocabularies; absent
  means 1 — pre-6.07c producers emit v1 rows only). `revision` is
  the publication revision of the row's last change; the pass
  marker's `object_revision` names the current revision, and
  unchanged rows persist client-side below it. Consumers dispatch
  vocabularies per row version and refuse unknown versions.
- `key_operations_observed` (additive): one proved-key aggregate or
  unknown-key summary as the snapshot row verbatim:
  `{revision, bucket, row}` plus the additive `version` (as in
  `object_observed`: the row's H9 section version, absent means 1)
  with `bucket` `known` (keyed by instance,
  object, category, role and metadata label) or `unknown` (keyed by
  category and reason). A revision bump alone re-emits nothing: rows
  emit when their row digest changed since the stream last carried
  them, or when their last record aged out of retention (rotation
  backstop). Rows never delete and are never summed as deltas; a
  greater revision replaces an older one. Sessions ride no stream
  kind: session lifecycle reaches the stream through `object_observed`
  rows' session attribution.
  Both object kinds stream change-driven like `edge_observed`: at most
  4,096 records of both kinds together per commit, first in first
  out; the rest wait, counted in that commit's
  `key_operation_events_deferred` (with `key_operation_events`
  counting the records the commit wrote). The exact sweep before
  `ended` writes every due or evicted row of both kinds, then settles
  all four kinds together: `ended.key_operation_events` counts the
  sweep's records and `ended.key_operations_unretained` the rows
  whose last record retention deleted (0 unless the retention cannot
  hold them; when all four unretained counts are 0, every last
  retained record equals its snapshot row). Row shapes, enums, sort
  orders and loss vocabulary are defined in [inventory
  v1](inventory-v1.md#object-observations-additive-within-v1) and the
  frozen
  [object_observations schema](inventory-v1-object-observations.schema.json).
- `started`: `{scope, clock: {basis, unit}, started_ns, limits:
  {callers, modules, edges, endpoints, inventory_endpoints,
  inventory_attach_modules, semantic_state, instance_semantic_resources,
  retained_history}}`.
  First event of every run. `inventory_endpoints` and
  `inventory_attach_modules` (additive within v1) are the run's
  Inventory attach-set limits (`budgets.inventory_endpoints.limit`,
  `budgets.inventory_attach_modules.limit`).
  `instance_semantic_resources` (additive) is the shared semantic allocation
  pool's byte limit, `budgets.instance_semantic_resources.limit_bytes`.
- `caller_event`: one caller-incarnation turnover —
  `{event: admitted, caller}`, `{event: exited, caller, reason}`,
  `{event: retired, caller, reason}` (old incarnation only, no authorized successor),
  `{event: exec_retired, old, new}`, `{event: reused, old, new}`, or
  `{event: admit_failed, pid, reason, budget}` where `budget` is
  `{resource, limit, requested}` or null (the same budget shape
  snapshot gaps carry).
  The additive `identity_context` has `version: 1` and `caller` for
  admitted/exited/retired, or `old` and `new` for exec-retired/reused. Each subject
  uses the compact caller projection below from the same publication revision.
  `admit_failed` has no identity context or invented incarnation.
  A caller minted by `admitted`, `exec_retired` or `reused` may be absent
  from the final snapshot `callers[]`: a proven-exited row retired after a
  presentation rendered it no longer appears there, while
  `budgets.callers.retired` counts it. Such a retired ID backs no final
  edge or instance. Consumers must therefore compare minted IDs as a
  superset of the snapshot, not an equality.
- `gap_recorded`: `{index, caller, module, pid, subject, reason,
  budget}` — a snapshot `gaps[]` entry minus `repeats`, plus its
  ordinal `index` (equal to its snapshot `gaps[]` index): gap identity
  only. Gap identity fields equal the snapshot's; `repeats` rides
  `gap_repeated`. Emitted once per distinct gap, on its first
  occurrence, in `gaps[]` order.
- `gap_repeated`: `{index, repeats}` — the gap with that `index` now
  stands at `repeats` (cumulative, integer >= 2). `index` joins on the
  `gap_recorded` of the same `index`, so a consumer reading lines
  independently, or after rotation, resolves it explicitly. Mid-run it
  is emitted only when a gap's count crosses a power of two (2, 4, 8, …),
  so a steady recurring gap costs O(log passes) lines per run and the
  stream goes quiet; mid-run values are lower bounds. One exact flush of
  every gap whose count differs from its last emitted value is written
  just before `ended` on every clean termination, so the last
  `gap_repeated` per index (1 if none) equals the snapshot's
  `gaps[].repeats`. A stream without `ended` was cut short (an
  error exit, or a signal on the non-dashboard path); its last
  values are lower bounds.
- `pass_committed`: `{pass, scanned, maps_matched, native_callers,
  scan_callers, totals: {callers, modules, edges}, new_gaps,
  suppressed_delta, gaps_suppressed, pending_aggregates}` — what the
  pass scanned and what it cost. `scanned` counts the members observed
  (deep-scanned plus maps-matched); `maps_matched` counts those past
  the deep-scan cap attributed by exact maps identity (see
  `inventory-v1.md`). The additive `pending_aggregates` counts settled
  aggregate losses (shed, unrouted, exhaustion, demoted-placement,
  INFO lane) still awaiting their disclosure rows: nonzero mid-run
  while the accumulators hold undisclosed loss, zero once the final
  flush disclosed them. Consumers that derive coverage from markers must
  read it beside `new_gaps`, or a mid-run stream reads clean while
  the text coverage line reads partial. A native
  run's stop commits once more after its last pass (the terminal witness
  reads, the final lifecycle drain, the binder's finish): that commit's
  incarnation events and gaps precede one more `pass_committed` with the
  additive `final: true`, the last pass's `pass` number and zero scan
  counts, so `new_gaps` still sums to every streamed gap. Exception: a
  still-silent run's final flush carries its one synthesized
  `joint_birth_unoffered` bootstrap gap outside any marker. A scan-only
  run that ends with zero completed passes by stop/deadline (not error)
  likewise streams its one diagnostic gap under a `final: true` marker
  with `pass` 0 and zero scan counts. Absent `final` means a scan pass.
  Every `pass_committed` also carries `unbound_rows`: the native
  witness rows staged since the previous marker that bound to no caller
  incarnation, as `[{module, reason, rows}]` in (module, reason) order —
  the per-pass delta of the snapshot's `modules[].unbound_use.reasons`
  (`reason` is an unbound code such as `no_live_caller` or
  `before_admission`). It never names a pid. At most 256 entries are
  listed; the rows of the rest are summed in `unbound_rows_truncated`
  (0 when nothing was cut). A scan-lane run always reads `[]` and 0.
  `modules[].unbound_use.entries` is snapshot-only: the stream carries
  row deltas per (module, reason), and per-reason entry deltas would
  need a new map.
  Every `pass_committed` also carries `edge_events` (the `edge_observed`
  records the commit wrote just before it) and `edge_events_deferred`
  (changed edges still waiting past the per-pass cap; see
  `edge_observed`), plus `instance_events`, `instance_events_deferred`,
  `semantic_edge_events` and `semantic_edge_events_deferred` — the
  same accounting for the two instance kinds under their one shared
  4,096-row per-commit quota — plus `key_operation_events` and
  `key_operation_events_deferred`, the same accounting for the two
  object row kinds under their one shared 4,096-row per-commit quota.
  Every `pass_committed` also carries `object_revision` (the current
  object publication revision; unchanged rows persist client-side
  below it), `object_status` (that publication's status) and the
  additive `object_version` (that publication's H9 section version;
  absent means 1). Consumers refuse unknown versions.
- `totals` (additive): `{pass, passes, callers, modules, edges,
  instances, semantic_edges, gaps, gaps_suppressed,
  pending_aggregates, refusals,
  entries: {logical, forwarding, made_by_recorded}, key_operations: {revision, status,
  objects, known_rows, unknown_rows}, deferred: {edge_events,
  instance_events, semantic_edge_events, key_operation_events},
  stream: {rotations, evicted_events, evicted_bytes}, stdout_lost:
  {lines, bytes}}` — a periodic snapshot of the current
  report-summary counts, emitted behind `--event-interval` (off by
  default) on file and stdout sinks alike. `pass` is the trailing
  pass number (the preceding `pass_committed`'s `pass`); `passes` is
  the completed-pass count, matching `ended`. Every count mirrors a
  value the report already carries: the section lengths, the coverage
  line (including the additive `pending_aggregates` of settled
  losses still awaiting disclosure — the same count the text
  coverage line reads, nonzero mid-run and zero after the final
  flush), the entry totals, the key-operation row counts, the
  emitter deferred queues still waiting after the commit, and the
  writer accounting (`stdout_lost` reads zero on file streams, which
  never shed; `ended` carries it on stdout streams only). At most one
  per pass, trailing its `pass_committed`; the cadence is
  phase-locked to actual emissions (a late pass moves the next due
  date by one interval instead of bursting catch-ups), rides the
  existing pass ticks with no new thread, and never delays stop. The
  stop commit emits none: `ended` and the final report already carry
  the final counts.
- `edge_observed`: one edge as the snapshot `edges[]` entry verbatim,
  plus the three derived presentation states `presence`, `capture`,
  `activity` and additive `identity_context` — computed from the same model the dashboard renders,
  never new capture. Production streams emit it (both lanes, classic
  and `--dashboard` paths) change-driven:
  - During the run a commit writes a record for an edge that is new or
    whose class changed since the record the stream last carried for
    it. The class is the edge's entries (the count's power-of-two
    bucket — 0, 1, 2–3, 4–7, … — plus `saturated`, `in_flight` and
    `observation`), its full `entries.coverage`, and `presence`,
    `capture` and `activity` (per-pass: `recently observed` when the
    count rose since the previous pass — except an in-flight edge, or
    one with active operations, which reads `operation initialized /
    in flight` instead: in-flight and operation state take precedence
    over a rise). A change to compact identity context also makes the edge
    due, including a metadata-only change with an unchanged count/class.
    Both ordinary checks and changes that revert while queued compare this
    context; a reverted queued record is omitted only when its class, count
    and context are already carried and that record is still retained.
    Other fields (mapping instants
    and interruptions, semantics) do not trigger a record by
    themselves. The recorded `activity` is window-free; only the
    dashboard display renders its own trailing 5 s `recently observed`
    window (`DASHBOARD_ACTIVITY_WINDOW_NS`) from `entries.last_seen_ns`.
    Records and the snapshot do carry `entries.last_seen_ns` (the
    edge's last observed rise, exactly as serialized) — the trailing
    window over it is display-only, never the recorded signal.
  - Since v0.3.0 (C7), a count change that is not a class change emits
    at most once per edge per 10 s, with the latest count: an edge whose
    exact count drifted past its last carried count becomes due again
    once 10 s passed since that record. Every record carries the latest
    count, so a class record resets the cadence too.
  - Each record is exact as of its write (`at_ns`), but mid-run values
    lag between records: until the edge's next record or the final
    sweep, `entries.count` may have grown (so a mid-run count is a lower
    bound — within its power-of-two bucket, or within the 10 s cadence),
    and the mapping instants, `entries.last_seen_ns` and the semantics
    may be stale. Only the sweep's records are exact for the run's end.
  - At most 4,096 records per commit. Further changed edges wait in
    arrival order (first in, first out), are counted in that commit's
    `edge_events_deferred`, and are written by the next commits with
    their state at that time; with the 32,768-edge limit an edge waits
    at most 8 commits.
  - Mid-run, an edge whose last record was deleted by retention is
    re-sent by the next commits (within the same cap), but only while
    one copy of every edge's record fits the retention (the condition
    below); otherwise re-sending would only evict other edges' records
    on every pass, and the final sweep accounts for it instead.
  - Just before `ended`, on every clean termination, one exact sweep
    writes every edge whose full payload differs from its last record,
    whose last record was deleted by retention, or that has none,
    uncapped (at most the edge limit, 32,768 by default). Live mapped
    edges are always included (their mapping instants move every pass),
    so the sweep is close to a dump of the live edges. It then makes room
    for the `ended` line first (rotating now if `ended` would not fit the
    live file), so any deletion `ended` would cause happens before the
    count. If a record it still needs was deleted, it writes one more
    contiguous copy of every edge when the condition below holds.
    `ended.edge_events` counts the sweep's records and
    `ended.edges_unretained` the edges whose last record is not retained
    once that `ended` line is written. The count is exact: it is taken
    for the `ended` line's own length, so it includes a rotation that
    line causes (when `--event-rotate-bytes` is too small for even a
    fresh file to take it) and only that.
  - Folded edges (additive within v1, v0.7.2): a streamed edge may
    be absent from the final snapshot `edges[]` when the departed fold
    removed it after it streamed (every folded edge streamed at least
    once: the fold waits for the first record). The streamed keys are
    then a superset of the snapshot, and the missing keys count
    into `budgets.edges.folded`. Consumers must
    therefore compare streamed edge keys as a superset of the
    snapshot, not an equality.
  - Replay guarantee: when `ended.edges_unretained` is 0, the last
    retained `edge_observed` per (`caller`, `module`) equals the
    snapshot's `edges[]` entry (plus the three states and the compact context
    of the final immutable revision) and every
    snapshot edge has one. That always holds for a stream with no
    `retention_evicted`, where also
    `sum(pass_committed.edge_events) + ended.edge_events` equals the
    `edge_observed` lines. Under retention it holds whenever one copy of
    every edge's record fits beside `ended`, that is when (sum of the
    edges' record line bytes + 32 B per edge + the `ended` line + 256 B)
    ≤ (`--event-max-files` − 1) × (`--event-rotate-bytes` − largest
    record line − 32 B − 2 KiB). The mid-run refresh uses the same
    condition with 8 KiB in place of the `ended` line.
    Otherwise `edges_unretained` counts the edges whose record retention
    deleted (the loss is also accounted in `retention_evicted`); read
    the snapshot, or raise the retention. A stream without `ended` was
    cut short; its last records may lag the run's end.
  - Volume: the original edge facts are typically 0.7–0.8 KiB, more with semantic
    mechanisms and operations. A commit writes at most 4,096 records
    (about 3 MB of the original edge facts, plus context), which happens
    only while that many edges change class or identity context
    or drift past their 10 s count cadence every pass (for example
    repeated health regressions demoting and restarting every watch).
    The sweep writes up to one record per edge
    (32,768 at the limit, about 24 MB of the original edge facts, plus
    context), twice in the fallback above.
    Size `--event-rotate-bytes` × (`--event-max-files` − 1) to at least
    the live edges × the record size, plus that margin, for the replay
    guarantee to hold under retention; the defaults (1 MiB × 5 files)
    must be sized for the actual contextual records. Compact identity adds
    at most 65,536 encoded bytes per emitted edge (typically much less);
    this bound does not apply to the existing semantic edge facts. Escaping
    and context bytes participate in the line-size, capacity, final-tail
    reservation and exact `edges_unretained` accounting above.
    The additional context bound alone permits up to 256 MiB per capped
    commit or 2 GiB per 32,768-edge sweep, twice when a fallback dump is
    required; these are limits, not typical volume or a bound on the full
    existing semantic payload. Use actual line sizes when choosing retention.
  - The producer keeps one digest per edge, bounded by the edge limit.
  - Order: a commit writes its `caller_event` lines, its gap lines, its
    `edge_observed` records, then its `pass_committed`, then at most
    one `totals` when `--event-interval` is due; at the end the
    exact gap flush precedes the edge sweep, which precedes `ended`.
  Its `entries` object is the snapshot's verbatim, including the additive
  `entries.coverage` (see `inventory-v1.md`). `capture` is `armed`
  (usage actually covered: counted, witnessed, or watched), `scan
  only` (a live mapping no usage producer instruments), `refused`,
  `retired`, `coverage lost` (the reason is in
  `entries.coverage`), or `watch ended` (a `watched_no_use` frozen
  when native capture stopped or its scope custody was lost before
  stop: `until_ns` is set, so the watch is a fact about
  `since_ns..until_ns` only, never `armed`). `activity` is `recently
  observed`, `operation initialized / in flight`, `used (recency
  unknown)` (witnessed use), `quiet` (only under a loss-free count or
  an ongoing watch — a fact), `unknown (lossy)`, `not covered`
  (nothing covers the edge's usage), or `unknown` (no live mapping, or
  a watch that ended: its interval stays in `entries.coverage`). The
  dashboard shows a watch that ended as `entries ?`.

### Compact identity context

An edge's `identity_context` contains exactly `{version: 1, caller, module}`.
Caller turnover contexts contain `{version: 1, caller}` or
`{version: 1, old, new}`. The caller projection contains exactly
`{id, pid, incarnation, start_time, authority, lifecycle, executable, status}`;
`executable` is null or `{dev, ino, mtime_secs, mtime_nanos, path}`. Authority
is `scan_pinned` or `native_exact`, never inferred from a path. Lifecycle is
`mapped`, `exited`, `exec_retired`, or `unknown`, as of this revision. PID
uses the existing observer `/proc` numbering; start time is the existing
clock ticks since boot. The module projection contains exactly
`{id, device_major, device_minor, inode, path, status}`. The IDs are the
existing capture-local caller/module join keys; names and paths are display
facts only.

Each subject's status is `observed`, `unavailable`, `path_budget`, or
`context_budget`. Only one path is included per subject: the caller's observed
exe path or the lexicographically first retained module path. A path exceeding
4,096 UTF-8 bytes before escaping becomes null with `path_budget`, preserving
the physical metadata. An absent path/executable is null with `unavailable`;
a missing subject retains its ID and makes its other fields null. If the
whole encoded context would exceed 65,536 bytes, subjects retain only their
IDs, with the other fields null and `context_budget`. No full module/caller
record, path array, hash/build ID, reason/history, semantic tree or object graph
is copied into context. No late live PID lookup fills missing identity.

The context belongs to the same immutable revision as its record, including
old/new caller retirement. It names a retained observation without depending
on an earlier dictionary record. Production does not replay full caller/module
dictionaries. A retained old edge cannot describe a later exit whose turnover
was evicted. Contextless earlier v1 records require their matching snapshot
for names; updated consumers must show unavailable rather than guessing, and
older additive consumers may ignore the new context.

A suffix with missing `started`/`ended`, evictions, a partial final line or
nonzero `edges_unretained` does not prove complete history or final state.
Order observations by `seq`, keep cumulative counts as lower bounds, and
never sum successive cumulative records for an edge.
- `caller_observed` / `module_observed`: full snapshot record shapes
  (test/sync emission only; production streams caller turnover as
  `caller_event` instead).
- `snapshot`: `{scope, passes, budgets, gaps_suppressed}` (test/sync
  emission marker).
  Its additive `budgets.instance_semantic_resources` is the same immutable
  charge-and-occupancy object as the JSON snapshot, defined in
  [inventory v1](inventory-v1.md#semantic-instances-additive-within-v1).
  Its additive `object_observations` is the snapshot's
  `object_observations` section verbatim, defined in [inventory
  v1](inventory-v1.md#object-observations-additive-within-v1).
- `rotated`: `{prior_file, prior_events, prior_bytes, rotation_seq}` —
  the new file's first line after every rotation. The boundary is
  explicit: the named prior file exists with exactly `prior_events`
  lines until retention evicts it (accounted in turn).
- `retention_evicted`: `{evicted_file, evicted_events, evicted_bytes,
  covered_events, covered_bytes, reason}` — the oldest rotation was
  deleted past the file bound. `evicted_events`/`evicted_bytes` are
  the deleted file's own lines/bytes; `covered_events`/`covered_bytes`
  re-cover the earlier evictions its inner records had covered, so the
  chain stays exact however deep it runs: retained lines plus
  accounted (direct + covered) always equal emitted. If the name holds
  another file than the one rotated there, that file is not deleted and
  `reason` says `the name holds another file; it was left in place` (on
  FAT, exFAT, FUSE and SMB, whose inode numbers change, a regular file
  at the name is taken for the rotated one).
- `ended`: `{ended_ns, passes, budgets, gaps_suppressed, stream:
  {rotations, evicted_events, evicted_bytes}, edge_events,
  edges_unretained, instance_events, instances_unretained,
  semantic_edge_events, semantic_edges_unretained,
  key_operation_events, key_operations_unretained}` — terminal marker
  with final budgets plus stream accounting; `counted_until_ns`, present
  after a native capture, is up to when the counts go (see
  `observation.counted_until_ns` in [inventory v1](inventory-v1.md)), where
  `ended_ns` can be seconds later; `edge_events` counts the
  final edge sweep's records and `edges_unretained` the edges whose
  last record retention deleted (0 unless the retention cannot hold
  one record per edge; see `edge_observed`). The instance pairs carry
  the same accounting for the two instance kinds, settled together
  with the physical edges over the one reserved `ended` line. The
  key-operation pair carries the same accounting for the two object
  row kinds, settled together with the other three.
  The semantic resource budget uses this terminal presentation's current
  charges, peak charges, refusals and occupancy; it never recomputes live
  registry state while serializing the event.
  On stdout streams (`--event-log -`, below) `ended` also carries the
  additive `stdout_lost: {lines, bytes}` — the lines and line bytes shed
  before it (a slow or closed reader). File streams never carry it.

## Transport and rotation

File transport: `--event-log <f.jsonl>` truncates/creates the live
file per run (each run owns its stream). Size rotation at
`--event-rotate-bytes` (default 1 MiB, plain or `K`/`M` suffixed):
when the next line would overflow, the live file syncs, renames to
`<f.jsonl>.<N>` (sequence continues past any prior run's files, never
colliding), and a fresh live file opens with its `rotated` marker.
Retention keeps the live file plus `--event-max-files - 1` rotations
(default 5 total); older files delete only with their
`retention_evicted` record in the live file.

Writes flush per event (SIGKILL-safe at the OS level) and sync on
rotation and after appending `ended`. If a post-start append, rotation,
flush or sync returns an error, inventory retires that writer, continues
observation to its ordinary stop, and attempts its independent report and
stdout. The command exits nonzero and identifies the failed sink. The
stream may end with a partial line; a failed record and `ended` are never
retried or fabricated. A visible `ended` does not prove successful sync:
the append may have succeeded before sync returned an error. Event-file
creation and the initial `started` append remain fail-fast.

Stdout transport: `--event-log -` streams the same
`p11scope/inventory-events/v1` JSONL lines to stdout — same schema,
same envelope, same sequence space, same kinds — for container
runtimes (`docker logs`, Fluent Bit, Loki) with no file mount. The
stdout stream is never rotated, and the rotation options are refused
beside `-`. One complete JSON object per line, flushed per commit
batch, never interleaved with other stdout text: `--json` and
`--dashboard` (which also own stdout) are refused beside `-`, and
the text summary moves to stderr. The move uses stdout's own rule
(five seconds without progress fails it with exit 1, counting
accepted bytes), so a large summary arrives whole or fails
explicitly. A stdout that stops reading or is closed (EPIPE, slow
reader) never stalls capture: each commit batch shares one bounded
wait, past which lines shed with counters — never retried, never
silent. `ended` gets its own fresh batch, so a sweep that consumed
the completion budget cannot shed it without waiting. Shed lines
keep their consumed sequence
numbers, so a slow or closed reader shows as seq gaps accounted by
`stdout_lost` (in `totals` and the terminal `ended`, in the `-o`
report's `event_output`, plus the stderr notices and the nonzero
exit), and a shed that leaves a partial line
is terminated before the next line so every delivered line still
starts at a line boundary. A line that does not parse as JSON is a
shed fragment: skip it; its `seq` gap and `stdout_lost` account for
it. Capture continues to its normal stop. Only an stdout that
cannot be acquired at all fails fast before scanning: an
unsupported fd type, a named FIFO with no reader, or a pipe or
terminal the observer may not write; an anonymous pipe with no
reader instead sheds every line and exits 1. A stdout closed at
exec is presented as `/dev/null`, so the stream is discarded and
the run succeeds. Do not allocate a TTY (`docker run -t`,
Kubernetes `tty: true`): stderr then joins the one stream, so the
moved summary and diagnostics interleave with events. Without a
TTY, CRI log collectors select `stream=stdout`.

## Privacy and loss accounting

Privacy bounds and loss accounting apply EXACTLY as to snapshots:
caller/module dictionary payloads carry exactly the snapshot caller/module keys;
edge payloads add the three derived states and the reviewed compact identity
projection from the same revision; gap payloads equal
snapshot gaps' identity fields (`repeats` replays from `gap_repeated`); no new capture exists anywhere in the stream. Gap
retention (`gaps_suppressed`) and budget refusals mirror the snapshot
document pass for pass.
Inline placement, the bounded rotation lifetime for event files, and
the `--event-log -` stdout transport (same records and limits, never
rotated, retention set by the receiving pipeline with no p11scope
lifetime bound) are authorized by the
[P5U amendment](../privacy/allowlist-v3.md#inline-inventory-identity-p5u-2026-10-09).
It adds no reads or capture and publishes no command line, environment, `comm`,
raw native tgid, task cookie or exec ID in these compact contexts.

## Caller metadata (additive within v1)

The opt-in source contract projects the shared `Presentation` revision.
Installed qualification remains open. Existing rotation and write-failure
accounting also applies to metadata events; there is no lossless metadata claim.

The contract carries the same immutable frame metadata in
snapshots, dashboards and the stream: JSON, snapshots and dashboard
consume exactly one `Presentation` revision. The bounded
`caller_metadata_changed` event is keyed by CallerId plus metadata
`revision` and fires on semantic payload changes from that same frame;
unchanged refreshes may update sample time in normal snapshots without
one event per refresh, and baseline events contain current state.
Migration, stale and historical transitions must reach all consumers;
diff may display metadata changes separately but never uses metadata
as a cross-capture caller/provider identity join or revises counters
from it.

## Example (abridged)

```json
{"schema": "p11scope/inventory-events/v1", "seq": 0, "at_ns": 100, "kind": "started",
 "event": {"scope": "pid:4242", "clock": {"basis": "CLOCK_MONOTONIC", "unit": "ns"},
           "started_ns": 100, "limits": {"callers": 4096, "modules": 4096, "edges": 32768,
           "endpoints": 1048576, "inventory_endpoints": 32768,
           "inventory_attach_modules": 32768, "semantic_state": 32768,
           "retained_history": 1024}}}
{"schema": "p11scope/inventory-events/v1", "seq": 1, "at_ns": 110, "kind": "caller_event",
 "event": {"event": "admitted", "caller": "c0"}}
{"schema": "p11scope/inventory-events/v1", "seq": 2, "at_ns": 110, "kind": "pass_committed",
 "event": {"pass": 0, "scanned": 1, "maps_matched": 0, "native_callers": 0, "scan_callers": 1,
           "totals": {"callers": 1, "modules": 1, "edges": 1}, "new_gaps": 1,
           "suppressed_delta": 0, "gaps_suppressed": 0}}
```

`caller_metadata_changed.event` has `caller` (capture-local CallerId),
`revision` (exact decimal string), and `metadata` (the snapshot object verbatim).
A pass emits at most4096 metadata records. Equal semantic components/status
with only changed time/revision need no changed event. Migration, stale,
historical and failed refresh changes do emit. A final bounded baseline emits
all current caller metadata before the existing final sweep and `ended`.
Metadata records can rotate out under ordinary stream retention; the existing
rotation/eviction counters remain authoritative. `started`, `pass_committed`
and `ended` carry the current `caller_metadata` option/census; pass and ended
markers include `caller_metadata_events` for records emitted there.
