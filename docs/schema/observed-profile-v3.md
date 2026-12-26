<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# `observed-profile.json` schema v3

Current exact schema identifiers:

- profile: `p11scope/observed-profile/v3`
- metrics: `p11scope/observed-profile/v3-metrics`

Schema identifiers are opaque dispatch keys. A v3 profile is not accepted as
v2, and the historical v2-metrics document is not accepted as a v3
profile. All profile fields documented by
[`observed-profile-v2.md`](observed-profile-v2.md) remain unchanged except for
the profile identifier, the `lane` discriminator, the six original additions
below, the six residual additions (`drain_proven`, `verdict_detail`,
`uretprobe_override`, `handoff_child_pid`, `p11scope_env`, `pid_namespace`), the stop-gate
outcome (`stop_quiescence`), the verdict
classes (`gap_classes` and its three published inputs), row identity
(`functions[].target`, `functions[].ordinals`, table linkage `exports`),
the `modules_skipped[]` named-prefix delta below,
and per-provider mechanism counts (`mechanisms[].by_module`).

`modules_skipped[]` extends the inherited v2 row: a module new to a
shared-scope Detailed capture may attach in part, as a named partial
gap, instead of being refused whole. Such a module appears in both
`discovery[]` and `modules_skipped[]`; its `reason`
opens with the attached-vs-total counts — `A of N endpoints attached;
calls through the others are not counted (provider_prefix)` for a
leading-tables prefix of an ordinary provider, `A of N endpoints
attached; calls through the others are not counted (provider_partial)`
for a function-level partial of one, `M of N template tables attached;
calls through the others are not counted (closure_prefix)` for a
late-start proxy closure array, or `K of M template tables attached;
calls through the others are not counted (closure_published_only)` for
an already-loaded unnamed layer's published-only spill — rather than
with `module needs`.
The whole-refusal (`module needs …`) and growth-omission
(`admitted module needs …`) openings are unchanged, and every kind —
whole refusal, growth omission, and any of the three named partials —
forces `PARTIAL`. The `inspect --system` catalog files a partially
admitted object under `refused` with the same named-gap reason; its
attached-vs-needed counts are in the reason text.

The inherited `functions[].latency_ns` timing-availability shapes also apply
to v3: counts has null timing, timestamps has measured total/max and null
percentiles, and latency retains the histogram object. A measured zero is
distinct from unavailable timing. These shapes do not change count authority
or combine aggregate and semantic-detail totals.

When a capture uses the prepared cumulative-counter reader, its evidence also
contains optional `counter_collection` metadata. Legacy captures omit this
object. Its exact keys are `mode`, `generation`, `read_window`, `status`,
`health`, `discontinuity`, and `failure`, plus an optional additive
`bank_gaps` object (`failed_slots` count with `health_failed`/`kernel_failed`
flags) that appears only when one bank's cells or evidence reads failed,
and an optional additive `rv_lower_bound` flag that appears only when the
RV table exhausted: per-RV counts are then a lower bound while endpoint
counts stay exact. Exact counter reads omit both. A gap read publishes the
last good snapshot as stale with the gap counts; only the first read of a
generation publishes its current rows, with zeros as unknown for the failed
slots.
This is a v3-additive disclosure
that introduces no new schema revision. Mode and positive generation identify
the accepted native read. `read_window` is either the measured monotonic
`{started_ns, finished_ns}` interval or null when that interval is unavailable;
it does not assert an atomic snapshot. Cached display ticks keep the original
read window and do not acquire another native read.

`status: "fresh"` has null failure and accepted health
`{saturated: false, contended: false}`, except a fresh read with a health
gap reports null health (the health read itself failed). A failed attempt
retains the previous accepted rows, mode, generation, and window with
`status: "stale"`, null health, and a finite failure cause; observed
saturation or contention remains explicit as `saturated` or `contended`.
A generation change sets sticky `discontinuity`. A failure, discontinuity,
`bank_gaps` object, or `rv_lower_bound` flag adds `counter_collection` to
the observation gap causes and requires `PARTIAL` with
`verdict_detail: "concrete_gap"`.
An unavailable initial read cannot produce zero measurements. A failed
terminal read publishes the last good snapshot as stale with `PARTIAL`;
a capture that never acquired a snapshot seals a degraded report with
`evidence.snapshot_failure` naming the failed read. This metadata
does not select a backend or add capture fields.

When a legacy (non-counter) aggregate read cannot read one slot's counters
or one kernel-evidence cell, its evidence also contains an optional additive
`legacy_collection` object. Exact legacy reads omit it. Its keys are
`unread_stats` (how many slots read zero as unknown), `rv_failed` (whether
the return-value table read failed), `unread_internal` (how many slots'
`internal_calls` read zero as unknown), and `unknown_evidence` (finite names of
the unread evidence cells). Documents written before nesting support
can omit `unread_internal`. When either nesting counter is present,
`legacy_collection` must include `unread_internal`, even when it is zero.
Zeros in the rows are unknown, not exact,
whenever this object is present. Like `counter_collection`, it adds
`legacy_collection` to the observation gap causes and requires `PARTIAL`
with `verdict_detail: "concrete_gap"`. This is a v3-additive disclosure
that introduces no new schema revision.

Every new v3 evidence carries a required `ring_accounting` object with
the per-ring cross-check accounts (`discovery`, `events`; a ring is
absent when it has no counters in the build or mode, which is unknown,
never zero; documents written before this disclosure predate the key
like any newer base key).
Each present ring carries `produced` (kernel submitted
records), `consumed` (userspace drained records), `dropped` (kernel
reserve failures), and, when the queued remainder is measurable,
`still_queued` and `unexplained = produced - consumed - still_queued`.
A live EVENTS ring omits both remainders (mixed record sizes make the
remainder unknowable until the terminal drain verifies the ring empty);
the terminal account is exact only when its final acquisition succeeded.
A failed final produced read or a regressing final snapshot retains the
prior triple as explicitly stale and files the cross-check (PARTIAL with
a `skipped` cause and a stderr line naming it) instead of certifying the
old numbers; consumed plus queued above produced is counter skew, filed
the same way apart from a positive `unexplained` count, which stays
saturated at zero. A measured nonzero `unexplained`
adds `discovery_ring_unexplained` or `events_ring_unexplained` to the
observation gap causes and requires `PARTIAL`: loss the reserve-failure
counter never saw is a named gap, never zero loss. This is a
v3-additive disclosure that introduces no new schema revision.

When a metrics+counter capture carries an endpoint selection (`--select-endpoint`),
the terminal evidence also contains an optional additive `selected_detail`
envelope. Captures without the flag omit it. Its keys are `selection` (the
requested endpoint plus its resolved slot, or the named refusal when the
resolve attempt failed or the window voided), `events` (window and driver
rows in tick order), and the close products `lineage`, `aggregate`, and
`detail`, which are absent until a window closes with recorded detail
deltas. K0 windows render `aggregate` and `detail` and omit `lineage`.
The envelope never merges into `counter_summary` — aggregate and detail
ledgers stay independent, so promotion and demotion cannot double-count.
If any resolve step cannot complete, or the window voids (exec of the
watched process, slot retirement, capture loss, or an unclean close
boundary), the envelope names the refusal and the aggregate alone
carries the capture.

The envelope's nested shape is closed. `selection` always names `endpoint`
and carries `slot` together with `file_offset` exactly when the name
resolved, the slot group's `names`, and a finite `refusal` word
(`endpoint_unknown`, a `promotion_*` word or an adapter word; reports
written before K0 may carry the retired `bundle_unavailable`). A
resolved selection may still carry a refusal for a later step the host
could not complete. The selection record never publishes process
identity: there is no PID/TID field. `events` is always present
(possibly empty); each row is one closed shape — a window row
(`reserved`, `bound`, `cas_won`, `cas_refused`, `closed`,
`cancelled_unactivated`, with request/caller/provider/seq and an optional
note), a `close_refused` row (view, endpoint offset, gate word), a
`reserve_refused` row (adapter word, nullable seq), a `start_refused` row
(human reason word), or a `promotion_outcome` row (`refused`/`ended` with
the human reason word, `active` with the confirmed pair). K0 windows emit
no event rows. `lineage` joins one window to its broad rows (request,
view, endpoint offset, broad and detail generations, bracketing seqs and
marks, nullable drift, `after_read` matched/unavailable/`mismatched:*`).
`aggregate` renders the broad deltas over the window interval and
`detail` the selected slot's own broad cells over the same window; both
carry per-mode cells (counts bare, timestamps with totals, latency with
buckets) and never a combined total.

When the host-scaled STATS budget trims the Detailed attach-slot
ceiling, the evidence also contains an optional additive `slot_sizing`
object. Captures whose default ceiling loads unchanged omit it
(absent, never null). Its keys are `requested_slots` (the compiled
ceiling), `effective_slots` (the loaded ceiling, never below 512),
`possible_cpus` (Linux possible CPUs, the per-CPU multiplier),
`mem_total_bytes` (host RAM; 0: not measured), `budget_bytes`
(`max(64 MiB, 1% of MemTotal)`), and `stats_bytes` (STATS plus RV
bytes at the effective count). The key is informational only: it
never feeds shares, verdicts, `gap_classes` or `completeness`, and
never forces `PARTIAL` — a module the sized ceiling cuts short still
lands in `modules_skipped[]` with its refusal, which forces `PARTIAL`
as before. Like `selected_detail`, it is a v3-additive disclosure
that introduces no new schema revision.

When a capture passes `--exclude-module`, its evidence also contains
optional additive `excluded_modules` and `unmatched_excludes` keys.
Captures without the flag omit both. `excluded_modules` lists one row
per distinct excluded file with `path`, `dev`, `ino` (the opened file's
fstat identity) and `processes` (how many in-scope processes mapped
it); `unmatched_excludes` lists the inputs that matched no mapped
file, in operator order. Like the disclosure above, these keys never
feed shares, verdicts, `gap_classes` or `completeness`: excluded
modules are a declared choice, not a loss, and the rest of the capture
can still be `exact`.

`unmatched_forwarding` is no longer written: `--forwarding-module` has no
effect. Documents from earlier versions may carry it (the inputs of that
option that matched no mapped file).

When a merge omits a planned row while pinless and capture end proves
nothing was lost — a canonical committed-state observation recorded the
same object re-pinned with exactly the same full opened identity as
before the omission (maps `dev`/`ino`, held-fd identity and content
hash, compared like-for-like against the baseline recorded at filing),
the file never diverged afterwards, and no per-module loss surface
moved during the omission window — the evidence also contains the
optional additive `pin_omission_notes` key instead of the `skipped` row.
The rejoin is observed at a live-candidate commit, a projection merge
over committed state, or the final settle — never from an uncommitted
candidate store — so a pin that retires again before capture end still
proves the heal; without a baseline (the file was never pinned before
the omission) sameness is unprovable and the skip stands.
Captures with no settled omission omit the key (absent, never null).
Each note carries `kind` (`transient_pin_omission`), the healed
identity (`path`, `dev`, `ino`, `sha256`), the omission window
(`omitted_ns`, `rejoined_ns`, `settled_ns`, with `duration_ns` covering
omission to rejoin), and the per-module loss counts at both ends (equal
pairs: entries skipped, history skips, refused, lowered). Like the keys
above, it never feeds shares, verdicts, `gap_classes` or `completeness`,
and an unproven omission keeps its `skipped` row as before. It is a
v3-additive disclosure that introduces no new schema revision.

When a capture passes `--module`, its evidence also contains the
optional additive `unmatched_modules` key, listing the inputs that
matched no mapped file, in operator order. Captures without the flag,
or whose every input matched, omit it. Like the keys above, it never
feeds shares, verdicts, `gap_classes` or `completeness`.

Under the default `allowlisted` policy, every emitted mechanism has
`params: null` with `params_omitted: "policy"` beside it, and
`templates.operations` is always empty. Every `params: null` carries a
`params_omitted` cause (`policy`, `no_shape` or `decode_failed`); the field is
absent when `params` is an array. The diagnostic
parameter/template representations in the inherited schema are not default
capture promises. Missing metadata is not evidence that the application used
none. Scan-only function slots whose table layout is not proven
standard (see `attribution_basis` below) remain
semantics-unverified/count-only; an accepted explicit manifest attests
only its exact object/name/offset claims.

Every `mechanisms[]` entry carries `registered`: `true` for an id the
BPF return path found in `MECH_SHAPE`, `false` for an unregistered
publication. Unregistered ids are public constants, so v3 documents
list each 32-bit one as a bare hex number with its call/error counts
(`params: null`, never decoded; a listed vendor id additionally
carries its display-only name) instead of only the
`evidence.unregistered_mechanisms`
total, which still counts every occurrence. Ids above `0xFFFFFFFF`
count in the total only. Like `selected_detail`,
this is a v3-additive disclosure that introduces no new schema
revision; historical v2 documents list registered ids only and lack
the `registered` key. `cgroups[].mechanisms[]` rows carry the same
`registered` flag with the same meaning.

Every `mechanisms[]` row also carries `attribution_basis`:
`"standard_layout"` when every observation of the id came through a
slot authorized by standard-layout scan evidence only (no manifest;
ruling 2026-11-11), `"manifest"` when a manifest/confirmed
slot contributed. `cgroups[].mechanisms[]` rows carry the same key
with the same rule applied to that cgroup's own observations, so a
per-cgroup consumer never borrows the merged root authority. Through a standard-layout slot only exact members of
the registered `CKM_*` registry (standard ids plus the listed vendor
ids) publish; any other value counts only in
`evidence.unregistered_standard_layout_mechanisms` and never appears as
a number. With a manifest/confirmed table, vendor and unknown 32-bit
ids publish by number as before. Like `registered` and `name`, this is
a v3-additive disclosure with no new schema revision.

Every `mechanisms[]` and `cgroups[].mechanisms[]` row also carries
`name`: the `CKM_*` name when the id is a known standard or listed
vendor mechanism, else null, never guessed. For values admitted
through a manifest/confirmed slot, naming is a display-only layer
over the generic per-number counts: removing the vendor table would
change only the displayed name, never counts, publication or row
presence. Through a standard-layout slot the same registry
(standard ids plus the listed vendor ids) is additionally the
publication gate described above, so there membership decides
publish-by-name versus count-only. Profile text shows the `CKM_*` name for known standard
and listed vendor ids, else `vendor-defined 0x…` (ids at or above
`0x80000000`) or `unknown 0x…` (other unknown ids), with counts; the
JSON rows carry the numeric id (`mechanism`) beside the name. Like
`registered`, `name` is a v3-additive disclosure with no new schema
revision. The per-id table holds 256 distinct ids per capture; shed
observations count in `evidence.mechanism_id_overflow` and force
`PARTIAL`.

The observer and `p11scope inspect` make zero PKCS #11 calls. Only the explicit
offline `p11scope-discover` helper loads a provider and makes exactly ten
pre-initialization `C_GetInterface` calls. Selection evidence is therefore a
bounded observation of application calls, or an optional offline manifest
fact; it is never created by probing the observed process.

## The metrics/profile evidence split

The two v3 lanes render deliberately different evidence objects from the same
capture, and a consumer must dispatch on the top-level `lane` field
(`profile` or `metrics`) before reading `evidence`:

- The **profile** lane (`render::profile_json`, verdict
  `verdict_with_selection(true)`) embeds `versioned_evidence`: the full base
  set plus the profile-only selection fields `interface_selection` and
  `attach_mechanisms` and the shared gap counts `pid_descendant_gaps`,
  `multi_rebuild_gaps`, `pid_descendant_gaps_admitted`,
  `member_stop_attached`, `member_stop_unattached`, and the learned-file
  counts `learned_staged_files`, `learned_event_loss`,
  `learned_cap_skipped`, and `learned_proof_gaps`. Its
  verdict is selection-aware: a descendant gap, a rebuild gap, or any
  selection loss forces `PARTIAL`.
- The **metrics** lane (`render::json`, verdict
  `verdict_with_selection(false)`) embeds `Evidence` directly plus the
  shared gap counts above, so only the two `#[serde(skip)]`
  profile-only selection fields are absent. Its verdict is blind to
  selection state by construction but gates on descendant gaps like
  the profile lane: a metrics capture that loses short-lived
  processes reads `PARTIAL` with the `pid_descendant_gaps` cause,
  plus the `metrics short-lived scope` gap row when any gap went
  never-observed (metrics-lane only, never filed on profile/trace
  or owned runs, which learn with their own rows). A metrics
  capture that loses nothing stays `COMPLETE`-eligible.

Both current v3 lanes include `attach_backend`: the existing Session's
`selection`, `fallback`, and `scope_filter` metadata. This disclosure does not
add selection verdict authority to metrics. Historical v2-metrics documents
retain their old shape without `attach_backend`.

The terminal trace `EVIDENCE` object follows the profile lane: it carries the
versioned-only fields and no `lane` key (it is an evidence object, not a
document). The release oracle enforces the split (`exact_evidence_keys` with
`profile=True/False`), the per-lane verdict scope, and the `lane`
discriminator value.

## Rescued stdout delivery

When the `-o` report cannot be written (a full disk, a quota, a read-only
remount), the already-rendered profile or metrics document is rescued to
stdout instead of being lost: one compact JSON document on its own line
(leading and trailing newline, no internal newlines), so a consumer
holding stdout alone can still find it when stderr is lost. The rescued
document carries an added top-level `delivery` object, absent — never
null — on healthy `-o` files:

- `rescued_after_output_failure` (string): the failed `-o` path as
  displayed, naming which write the rescue replaces.
- `output_error` (string): the `-o` failure as displayed
  (`{error:#}`), so the cause survives when stderr is lost.

Both keys are always present exactly when `delivery` is present. The
object is publication metadata only: it never feeds shares, verdicts,
`gap_classes`, or `completeness`, and the release oracle's exact
evidence keys are unchanged (top-level stays open). Like the additive
disclosures below, it introduces no new schema revision.

## Added `evidence` fields

`counted_until_ns` is the `CLOCK_MONOTONIC` instant up to which the counts
go: every call that entered before it is counted unless a gap says
otherwise, and later calls are not. The counts of all libraries stop at
the same instant, the moment the capture stopped counting; a report sealed
from an earlier reading of the counters gives the start of that reading.
Compare it with `scheduling.phase_mono_ns`. The coverage line of the text
view gives it as the time after the probes attached, when the report was
sealed at least a second later, and always with `-v`. The key is absent
when the instant is unknown.

`interface_selection` is always present and has exactly these keys:

- `providers`: sorted, unique `{module, coverage}` objects. `module` is the
  zero-based `evidence.discovery[]` index. `coverage` is exactly `observed`,
  `observed_uncovered`, `absent_covered`, or `absent_uncovered`. At most 512
  providers (fewer when fewer modules were discovered); past the bound the
  array truncates with `selection_truncated` set.
- `standard_exports`: sorted, unique `{module, status}` objects. `status` is
  exactly `present`, `outside_module`, `legacy_absent`, `required_absent`, or
  `unresolved`. The historical absence labels both describe a known absent
  optional export; neither asserts a provider-version requirement. Current
  captures emit `legacy_absent` for known absence regardless of table metadata.
- `inventory_surfaces`: at most 512 sorted `{module, ordinal, kind}` objects.
  `kind` is `legacy` or `interface`; `ordinal` starts at zero and is contiguous
  within each module.
- `tuples`: at most 16 distinct capture-wide selection tuples, sorted by the
  fixed field-order serialization listed below. Input JSON object key order is
  irrelevant to sorting and duplicate detection. The bound is global, not per
  provider.
- `selection_truncated`: boolean; true when a tuple, match, surface, or other
  selection fact exceeded its bound or could not be retained.

Each tuple has exactly `module`, `request`, `rv`, `result`, `table_match`,
`inventory_matches`, `authority`, and `count`. `count` is a positive saturating
u64. `request` and a non-null `result` each have exactly `name`, `version`, and
`flags`. Request `flags` is the caller's scalar CK_FLAGS argument (u64). Result
`flags` is a finite class, never the returned word: `zero`, `fork_safe`
(exactly `CKF_INTERFACE_FORK_SAFE`), or `other` (any other bit pattern). The
returned word is read through caller-writable memory, so the kernel reduces it
to this class before the record leaves the probe. Name classes are `null`, `exact_standard`, `other`, and
`unreadable`; version classes are `null`, `unreadable`, `v2_40`, `v3_0`,
`v3_1`, `v3_2`, and `other`.

`inventory_matches` contains at most 16 sorted, unique
`{surface, name_agrees, version_agrees}` objects. Each surface index must exist
and belong to the tuple's module. `table_match` is true exactly when this array
is nonempty. Authority is exactly `inventory`, `selection_count_only`, or
`none`: inventory authority requires a readable successful result and at least
one match. Count-only authority has no match and requires a successful query
with a non-null table observation whose targets passed identity and ABI checks.
Names, version labels and returned flag classes do not decide count-only
support. A null table cannot authorize counts; an unreadable version header
can coexist with individually validated function targets. Unknown API names
remain `unknown`, with the observed ordinals preserved.
Count-only authority applies to a live or offline selection-only target, grants
no inventory match, is semantically unauthorized, and forces `PARTIAL`. The
profile tuple does not expose a helper selector or `semantic_authorized` field;
those are not part of the observed-profile-v3 shape.
A successful matched result with an unreadable/null name or version retains its
match but has `none` authority. The corresponding agreement boolean is false;
legacy surfaces always have `name_agrees: false`. A nonzero `rv` has null
`result`, no matches, and `none` authority. An `rv` of zero with a null
result (a null table output) is handled uniformly with nonzero `rv`: null
`result`, no matches, `none` authority.

`attach_mechanisms` is a sorted, duplicate-free subset of `per-offset` and
`uprobe-multi`, derived only from successfully owned links. Before the
uprobe-multi attachment slice, a nonempty array can contain only `per-offset`.

`unpublished_mechanisms` is a u64 count, always present: approved mechanism
ids the `MECH_SHAPE` publication could not fit. When the approval union
(the official PKCS#11 3.2 catalog plus the configured registry) exceeds
the map's 1,024 entries, the session publishes the official catalog first
and then registered ids in ascending order up to the cap, instead of
refusing to start; this count gaps the unpublished tail. Unpublished ids
count through the existing unregistered path (counted, never decoded),
and render-side shape notes are computed over the published subset only.
With the shipped registry the count is 0. Nonzero forces `PARTIAL` with
the `unpublished_mechanisms` attribution cause.

`semantic_key_budget` is a u64 limit, always present: the enforced
per-capture semantic-state key budget (262,144). At most this many keys
are ever held across every semantic map: live-state keys return to the
budget where their entries are removed, while report rows stay kept and
stay counted. Every refused admission counts in
`semantic_state_drops`. It never feeds shares, verdicts, or
completeness — it states the report's own budget so a reader can tell a
fitting capture from a spent one.

`attach_backend` is always present in both v3 lanes and says how the session
chose its static attach backend, as
the inventory document's `observation.attach` does. The backend is chosen by
functional probes, never by the kernel version:
- `selection`: the operator's `--attach-backend` (`auto`, `multi` or
  `singles`).
- `fallback`: why `auto` runs per-offset links instead of uprobe-multi, else
  `null`. The reason is built from fixed text and the kernel's error. It
  never names a provider path or a process. Three cases produce one: the
  uprobe-multi functional probe failed; under `--pid`, the kernel pid filter
  was not proven; or the kernel refused the uprobe-multi attach.
- `scope_filter`: under `--pid`, what keeps other processes out of the static
  probes besides the in-BPF PID guard. It is `kernel-pid+bpf` when the
  uprobe-multi links name the target, which the probe allows only after it
  proves that the kernel pid filter covers every thread of the named process
  and no other process. It is `perf-task+bpf` when each per-offset link is
  bound to the target's task. It is `null` under `--cgroup` and `--system`,
  where links are process-wide and the in-BPF scope gate decides.

A PID-scoped uprobe-multi link never names pid 0.

`object_capture` is always present in both v3 lanes and says whether this
build captures object attributes (build scope, identical for every capture
of the binary). It never gates the verdict — P0 scope is complete when P0
facts are complete; this disclaims attribute coverage instead of claiming it:
- `available`: boolean; `false` in v0.4.0 stub builds, `true` in FULL builds.
- `reason`: finite machine reason when unavailable, else `null`. The one
  v0.4.0 reason is `not_enabled`: the stub feature compiled attribute
  capture out.

`learned_staged_files`, `learned_event_loss`, `learned_cap_skipped`,
and `learned_proof_gaps`
are saturating u64 counts from kernel file-open learning (the fanotify
drain, system scope, profile/trace lanes), always present on both the
profile and metrics lanes and zero when nothing was learned. On
non-owned metrics all four read zero (no owned proofs and no
fanotify drain exist there); owned-run metrics may stage, lose, cap,
and file proof gaps through run-tree learning, which is policy-independent.
`learned_staged_files` counts
provider files the drain proved on held bytes and staged for later runs;
it is informational and never a verdict input. `learned_event_loss`
counts queue overflows, lost drain tails, and unexpected drain deaths
(each +1; any means some provider files may not have been learned).
`learned_cap_skipped` counts candidates refused by the 32-file
per-capture cap plus provider tables refused by the 32-module
learned-table cap (a second budget beside the file store).
`learned_proof_gaps` counts settled proofs that stayed unproven, one
per parked doubt (each +1; the fixed-name gap row carries the verdict,
never the count). Each loss
files its own aggregate gap row in
`evidence.skipped` per capture (repeat filings dedupe to the same row;
vocabulary below), and every learned row forces `PARTIAL` through the
`skipped` observation cause. Unavailable learning (no fanotify marks)
files its own row once and the capture continues with ordinary
discovery only.

`deep_scan_selection` is present if and only if the initial discovery
pass ran over the deep-scan cap (`--max-scan-pids`, default 1024);
otherwise the key is absent, never null. The profile, metrics and
terminal trace lanes all publish it there. It carries the counted gap
as four u64 counts: `processes` (user processes in scope at
discovery, kernel threads excluded), `deep_scanned` (retained
deep-scanned views), `shape_covered` (unselected processes sharing an
examined exact `.so`-set with one retained view), and `scan_cap`
(the configured cap). `processes` is strictly above `scan_cap`;
`deep_scanned` never exceeds the cap; `deep_scanned` plus
`shape_covered` never exceeds `processes`. The remainder
(`processes` minus both) held unique shapes past truncation, unmapped
individuals, or unavailable snapshots — truly unexamined, never
guessed. The object never feeds verdicts by itself; the paired
finite skip below carries the `skipped` observation cause.

`discovery_retry_classes` is present if and only if discovery folded at
least one retry note into the per-class noise accumulator; otherwise
the key is absent, never null. It carries the complete per-class retry
breakdown as an object mapping each nonzero noise label to its
saturating u64 count over the whole capture (initial discovery plus
live): `process-ended`, `maps-snapshot`, `object-missing`,
`process-view`, `stale-view`, and `other`. The counts fold every retry
note, including object-level skips and transient watch-scan races that
file no `skipped` row, so they do not reconcile one-to-one with
`skipped` rows. Labels and counts are finite — the stderr first samples
that may name target paths never reach this key. The object never feeds
verdicts by itself. The verbose text names every nonzero class with
its count as one coverage fragment (`discovery retries: <words>
x<count>, ...`, alphabetical by label, with user words for the
`process-view` label); the concise text names one total
(`discovery retries: <count>`), so a folded row count no longer
hides its multiplicity either way; the concise coverage line stays
one line with it. This is a v3-additive disclosure that introduces
no new schema revision.

`pid_descendant_gaps` and `multi_rebuild_gaps` are saturating u64 counts,
present on both the profile and metrics lanes.
`pid_descendant_gaps` is zero for exact PID scope because process-creation
tracking is not attached there. For cgroup scope it counts destination-
authenticated ingress gaps: a newly admitted child `ProcessView` after a
membership refresh, or a valid leader-exit boundary that cannot match an
admitted process generation. Initially retained views are seeded without a
count, and each admitted generation or unmatched exit is counted at most once.
Creator records are semantic hints only: ordinary fork may retain the parent's
state, while `CLONE_INTO_CGROUP` never inherits; neither creator event itself
increments this counter. The fields are always present and zero when the
corresponding path did not lose evidence. Process creation, exec and exit
tracking are required: a capture that cannot attach them does not start.
Arbitrary enter-then-migrate-out before refresh or exit remains
outside W3's completeness claim. A novel unmatched exit latches one lower-bound
overflow increment when the bounded ledger is full. If admission already
counted the gap, coalescing overflow marks `PARTIAL` without another increment.
Replays and further unremembered keys do not increment again.

`pid_descendant_gaps_admitted` is the fresh mid-run admissions inside
`pid_descendant_gaps`: members the capture admitted (and scanned) whose
pre-admission life is still unobserved. Never above the total; the
remainder (exits, prune and finish sweeps, sentinels and
removal-boundary gaps) was never observed — members sighted in
a walk but never scanned land in the remainder too. The text row splits
the count (`<total> short-lived process gaps (<admitted> seen after
start, <rest> never seen)`); the total still gates the
verdict on both lanes, and the split never feeds shares, verdicts, or completeness.

`member_stop_attached` counts run-tree provider mappers the member-stop
backstop held until their probes attached; `member_stop_unattached`
counts run-tree provider mappers resumed before attach, each of which
filed a first-use row. Both are zero where the hook never ran. When at
least one mapper attached with none unattached, every recorded load
resolved benignly, the loader aggregate's only roots are the
unconfirmed hold's unproven timing, and no learned-file row exists,
the text folds the partly-paused-load row and the unconfirmed
loader-tracking row into one: `<n> load(s) held only by the member-stop
backstop` when every counted load is a proven hold
(`member_stop_attached` ≥ `pause_partial`), otherwise `<held> of <n>
loads held only by the member-stop backstop`, where `<held>` is
`member_stop_attached` and `<n>` is `pause_partial`. The verdict stays
`PARTIAL` and JSON keeps both causes. The backstop proof is
at-least-one per capture, not per counted load: the row count rides
`pause_partial` while proven holds are counted separately in
`member_stop_attached`, so the text never claims more held loads than
were proven. The counts never feed shares,
verdicts, or completeness.

`gap_exe_hints` is present if and only if the capture armed extensive
mode (`--track-short-lived`) over a `--cgroup`/`--system` scope;
otherwise the key is absent, never null. The trace, profile and
`--mode metrics` lanes all publish it there. On exact-`--pid` and
owned-`run` captures the flag arms the PID consumer instead (see
`target_exec_hints` below) and this key stays absent.
It classifies the novel unmatched-exit subpopulation of
`pid_descendant_gaps` (admissions and overflow sentinels carry no hint)
into finite static-linkage classes: `links_provider` (the dead
executable names a pinned watched provider within two `DT_NEEDED`
steps), `links_pkcs11_loader` (it names `libp11-kit.so.0`),
`no_static_link_within_scope` (the in-scope needed set completed with
neither), and `unknown` (unverifiable or over budget — never a partial
result presented as complete). Every publication carries
`"label": "STATIC HINT"` and the scope string
`"D-transitive depth=2 objects<=32 edges<=128 exe-bytes<=1MiB
capture-bytes<=64MiB names<=255B verdicts<=1024"`. The four counts are
saturating u64s summing to the analyzed subpopulation, never to
`pid_descendant_gaps` itself. The `pid_descendant_gaps` denominator
key rides both lanes, so the split classifies the same
subpopulation under `--mode metrics` too.
Hints are never calls, never verdicts,
never merged into call or attribution shares, and settle no birth,
admission, absence, or call (R57). `dlopen`-only provider use is
invisible by design and reads `no_static_link_within_scope`.

`target_exec_hints` is present if and only if the capture armed
extensive mode over exact-`--pid` scope (trace/profile/metrics
`--pid` or owned `run`); otherwise the key is absent, never null.
On `--cgroup`/`--system` captures this key stays absent (no single
target exists there). It classifies the
validated-target-exec subpopulation — exactly one hint per target
exec matched to the live retained target — into the same four
static-linkage classes with the same `STATIC HINT` label, scope
string, saturating-u64 counts and hint discipline as `gap_exe_hints`.
Unvalidated execs are outside the subpopulation and add no count, not
even `unknown`. A zero split means no validated target exec was
observed, never "no provider use".

`gap_exit_mappings` is present when the capture armed extensive
mode over a `--cgroup`/`--system` scope in the trace or profile
lane; absent, never null, otherwise. Unlike `gap_exe_hints`, it
never publishes under `--mode metrics`: instance hooks never
attach there, so the exit map never arms — use profile/trace for
`mapped`. It
splits the same novel unmatched-exit subpopulation of
`pid_descendant_gaps` (admissions and overflow sentinels carry no
verdict) by the kernel's exit-time answer: `mapped` (the kernel
recorded a localized mapping of a watched provider file by the
exiting leader at some point while watched, with no disqualifying
refusal; the cells persist across unmap and exec, so this never
means the file was still mapped at the exit instant) and `unknown`
(no record, shared mm, refused hooks, late watch, local fault, or
empty slots). It is a kernel observation, not a static hint, so
it carries no label or scope: the
value is exactly `{"mapped", "unknown"}` as saturating u64s summing
to the classified subpopulation, never to `pid_descendant_gaps`
itself. Multi-threaded exits read `unknown`: a process with more
than one mm user never localizes its mappings, so its empty slots
are not a negative. A late watch (inserted between the process's
exec and its exit) reads `unknown` for the same reason: mappings
established before the watch are invisible. The two counts never
feed calls, callers, shares, verdicts, or births, and an exit never
settles a call (R57). There is no "did not map" publication: nothing
here proves a process did not map a watched provider.

`task_uprobe_link_losses` is a saturating u64 count of matched leader-exit
records whose retained process generation proved that a member of the process
group remained live. It is settled from the generation-bound process view, not
from an independent process probe, and is counted at most once per process
generation. It is assessed at capture end: under system or cgroup scope, with
process-wide static probes and no lost or unprocessed discovery records, a
matched record whose generation provably fully exited, with no discovery record
from its thread group stamped at or after its leader-exit hook, contributes 0.
A nonzero value closes that view's owned selection coverage and forces
`PARTIAL`; it is not merged into process-tracking or generic discovery-loss
counters.

`coverage_retired_slots` is a saturating u64 count of distinct live
attached counting probe points retired mid-capture with possible loss
(scope, never a missed-call count). A probe point is one endpoint: the
provider file's exact opened identity (the capture-local pin when the
file has none, which can only over-count) plus the endpoint's file
offset. It is assessed at capture end from the engine's retire ledger:
a mid-capture global retirement that detached attached counting probes
with no same-apply reattach adds each of its probe points once, so
repeated retire/re-attach cycles of one provider count its points once,
whether or not the module later revived. A retirement whose every
scanned mapper of the object exited or provably left the scope (a ready
expected removal with no rejected key and no other committed scan of
the object) is parked: it adds nothing, opens no window and files no
row. A parked retirement counts, opens its window from its detach
instant and files its row when a live process is later seen mapping
the module (the new mapper's calls before the re-attach were not
observed); a same-tick admit and re-attach closes the window at the
re-attach. Promotion has no cover check: any re-attach a mapper
announces promotes first, so a parked entry is never dropped for
cover returning — one whose module never regains a mapper never
surfaces, while a mapper seen after an unannounced re-attach opens
the window late (conservative over-disclosure). A nonzero value
forces `PARTIAL` through the `coverage_retired_slots` observation cause
beside the `skipped` cause carried by the paired `counting coverage`
row, whose intervals ride the affected records' `unobserved_windows`.

`kept_hooks` is an optional list, absent when empty. It has one text per
slot that should have left the capture but kept its hooks, because the
session was already stopping and could not have put the other functions of
the same attach group back. Such a function was watched, and its count may
include calls made after it should have left. The list forces `PARTIAL`
through the `kept_hooks` observation cause; it is not an attach failure.

`abi_refusals` is a u64 count of scoped probe processing refused because the
execution-mode selector is unsupported or does not match the target-width
specialization selected from the retained pinned object. It counts refused probe invocations,
including returns and tail-call workers, rather than complete PKCS #11 calls.
It contains no raw selector or register values. An unsupported entry adds no
entered call; an accepted entry whose return has an unsupported mode remains
an uncompleted call, with no fabricated return value. The field is always
present in v3 profile, metrics and terminal trace evidence; nonzero forces
`PARTIAL`.

`nest_suppressed` is a u64 count of same-object nested entries the kernel
folded once at their outer call: counted in no app total, never in a gap.
The fold is unconditional: a nested same-object call still counts
once, at the outermost entry the application called. A nested length
endpoint under a kindless same-object outer now relays the inner's
approved signature-length scalar to the outer's pending key row, so
the outer's row completes sized exactly once (the first nested relay
source whose approved snapshot is accepted fills the row; later fills
are refused); the relay adds no call count, no START and no END for
the inner. The relay stays fail-closed and the outer stays unsized, as
before, when a same-slot recursive outer returns before the inner
relays, when a tail cascade names a slot other than the outer's,
for SCELL-kind inners (only the V-scalar `C_Verify`/`C_VerifyFinal`
sources relay), when either slot links the base pair instead of the
length pair, for a count-only inner or outer, and when the outer
has no nested inner at all.
The per-slot `internal_calls` counts behind `--count-internal-calls` are the
same firings broken down by slot. `nest_untracked` is a u64 count of entries
the kernel counted without nesting checks (tracker full or breaker tripped;
an untracked tail-jump wrapper, which never returns, is counted but opens no
call record), plus slots whose provider object could not be published
at attach (their entries count legacy for want of suppression): a mixed
nesting-gap unit,
never a pure entry count. Same-provider nesting among the affected
calls may still be double-counted. Both fields are
always present in v3 profile, metrics and terminal trace evidence; nonzero
`nest_untracked` forces `PARTIAL` through the `nest_untracked` observation
cause, while `nest_suppressed` never does.

Residual: a suppressed frame that never pops (a suppressed inner
whose return is lost) keeps suppressing later same-object traffic as
internal without tripping — that shape is online-indistinguishable
from a live outer with genuine internal calls. Such calls are counted
only in `nest_suppressed`/`internal_calls` while the verdict stays
`COMPLETE`, so a large suppressed total against application-side
counts points here first. The return loss can come from out-of-band
link death, from the kernel skipping a uretprobe once a task has 64
nested ones, or from a multi-group rebuild detaching surviving
members' links while a call is in flight. Only suppressed entries,
which never opened a START row, stay evidence-invisible this way: a
counted frame whose return is lost — including the counted wrapper
of an unmarked tail jump, whose stuck frame is counted, not
suppressed — leaves an open call counted in `in_flight_at_end` and
the verdict reads `PARTIAL`, beside any separate link-loss
disclosure (`coverage_retired_slots`). Exact tail marking and
entry/return pairing are what keep the suppressed shape absent.

`scheduling` gains the Phase 2 responsiveness sub-objects, all always
present with closed keys. `stage_ms` and `stage_invocations` split the
discovery batch into `scan`, `pin`, `bind`, `plan`, `merge`, `projection`,
`attach`, `drain`, and `cleanup` leaf-span totals and counts (a different
clock from `phase_ms`; no identity between them). `stage_unknown_clock`
counts spans dropped for a failed clock read. `longest_op` names the
longest single span (`stage`, `op`, `duration_ms`), all null when none was
recorded. `inter_drain_gap` is the bounded gap distribution (`samples`,
bucket-upper-bound `p50_ms`/`p99_ms`, exact `max_ms` agreeing with
`max_inter_drain_gap_ms` whenever samples exist). `newcomer_queue` carries
first-seen-to-admission ages (`admitted`, `max_admitted_age_ms`,
`mean_admitted_age_ms`, `pending`, `oldest_pending_age_ms`, `dropped`,
`max_dropped_age_ms`, plus `admitted_unknown`, `dropped_unknown`, and
`marks_dropped` for clock-unknown or cap-dropped marks). A refresh-overflow
drop reports the newcomer's wait since diff discovery (its first-seen diff
mark); a never-diffed pid — a refresh-first arrival dropped before any
diff marked it — reports unknown age (`dropped_unknown`), never zero.
`resource` is the `/proc/self` timeline (`start`, `readiness`, `end`
samples of `rss_kb`, `utime_ms`, `stime_ms`, `read_bytes`, `write_bytes`,
each null on a failed read; `samples` and `last_periodic` summarize the
bounded periodic series). `max_rss_kb` is the process peak RSS: the
kernel high-water mark (`VmHWM` from `/proc/self/status`, read at each
scheduling snapshot), which covers the intra-tick transients and the
post-loop finalization the sparse periodic samples never see. When the
peak read fails (non-Linux, a failed `/proc` read), the periodic-sample
maximum is the fallback; `null` means neither read RSS. `tail_publishes`/
`tail_skips` count executed versus provably redundant batch-tail
publications.

## Pre-arm watch keys on `evidence.discovery[]`

Modules named by `--prearm-module` (packet 6.13) carry `watch`; only
`watch` is pre-arm-only. `attached_at_ns` and `unobserved_windows` merge at
evidence assembly onto every module with attach stamps, including generic
captures without pre-arm watches (a module that missed the initial build
discloses `late_discovery`). `sources` gains the one new label
`"prearm"` (canonical order `scan`, `manifest`, `prearm`); pre-arm-only
modules read `corroboration: ["uncorroborated"]`, and pre-arm never emits
decoded tables. `watch` is `{since_ns, state, until_ns?, ended_by?,
changed?}`: `state` is exactly `pinned_unarmed`, `armed`, `armed_idle`,
`unavailable`, or `ended`; `since_ns` is always present (null until armed);
`until_ns`/`ended_by` appear only when the end actually happened
(`ended_by` is exactly `attached`, `scope_end`, `stop`, `object_changed`,
`health_loss`, or `scope_uncertain`); `changed` is the
`{last_ok_ns, detected_ns, previous_ino}` uncertainty bracket.
`attached_at_ns` is null or a `CLOCK_MONOTONIC` instant, merged at evidence
assembly from real attach-complete stamps (with `--counter-mode`: the time
the private counters were switched on). `first_attached_at_ns` (additive) is the
module's first complete attach instant in the same clock: for each
endpoint (the declared set under a watch, else every attach point of the
module) the earliest real stamp over every slot the plan ever held for it,
then the maximum over the endpoints. `attached_at_ns` follows the current
slots, so a probe replaced mid-capture moves it later; `first_attached_at_ns`
stays at the first attach. It is absent when any endpoint never attached.
Calls after it are observed unless another disclosed window says
otherwise, with one known exception: a mid-capture probe replacement can
miss calls in its detach-reattach interval. A global retirement of live
counting cover discloses that interval as a `coverage_retired` window
below; a same-apply replacement's sub-apply interval is still not
disclosed as a window (at most a `physical static probe gap` row in
`skipped`, without times).
It bounds the first-use gap, it is not a missed-call count. It may stand beside a
null `attached_at_ns` when a replacement attach failed after the first
complete attach. `first_attach_points` (additive) lists each endpoint that
ever attached as `{file_offset, began_ns, attached_ns}`, one entry per
endpoint file offset: the earliest stamp at that offset over the
declared endpoints plus every plan slot of the module (a second pinned
identity of the same file, such as the same inode under another device,
can attach first), so no point follows `first_attached_at_ns`, which
keeps its declared-set meaning and may exceed every point: the instant just
before that endpoint's own first native attach call (its return side;
the attach batch's start when that round has no usable clock; `null`
when no clock could be read) and that attach's completion stamp. Counts are completed calls, so no call that
entered before `began_ns` is counted and every call that entered after
`attached_ns` is, unless another disclosed window says otherwise (or a
later replacement's interval missed it, as above); only
calls entering while that first attach ran are ambiguous. Absent when no
endpoint attached. `unobserved_windows` is a list of
`{start_ns, end_ns, reason}` with `reason` exactly `pre_attach`,
`late_discovery`, `mapped_unattached`, `health_loss`, `scope_uncertain`,
or `coverage_retired`; absent means undisclosed, and an explicitly empty
list reads as exact only with a witness-ordering or pause-gate proof
behind it. Key presence
never proves exactness. A `coverage_retired` window opens on each
retired module when a mid-capture global retirement detaches live
attached counting probes with no same-apply reattach, unless the
retirement is parked (every scanned mapper exited or provably left the
scope and none remains, see `coverage_retired_slots`); a parked
retirement opens its window when a live process is later seen mapping
the module.
`start_ns` is the detach decision instant, conservative by the async
worker latency. Each module's window closes when that module
re-attaches (a partial revival closes only the revived modules'
windows), else it reads open-ended at capture end. A module keeps at
most 8 windows (an engineering bound on memory and JSON size); a retire
after the module's last window closed, when the module already holds 8,
folds into its last window, which becomes the conservative hull of both
(the earlier start, open until the module re-attaches again), and
counts in the record's `coverage_retired_folded`. A retire absorbed by
a still-open window counts no fold. That key (additive, u64) is present
exactly
when the module has a counting-coverage retire window, `0` when no
retire folded, and absent otherwise; it stays when an unreadable clock
omits an open window. An owned-run retirement composed with same-apply
reattach files no window; a pure owned retire with no same-apply
reattach files one like any live retire. The intended silence is the
paused ExecRefresh/static-to-exact generation turnover, whose reattach
carries the new generation while the owned child is stopped. The
implemented exclusion is apply-wide: any non-empty `delta.new` or
`delta.replace` silences an all-owned retire, including a reattach on
an unrelated endpoint or provider — narrowing to the turnover awaits
an owner ruling. Finalize-time stale-generation cleanup
is outside this witness: when a process generation changes after link
mutation, its orphaned targets detach with only the generic `live
discovery generation` row (and, when unpublished additions are left
for a later tick with nothing undone, no gap row at all). Exited
generations have no live victim, like the ended path; the remaining
shape — a stale view that exec'd while keeping the provider mapped,
stranding a not-yet-admitted caller until reattach — stays undisclosed
pending lifecycle judgment. Every
window carries conservative outer bounds, never a missed-call
estimate; the distinct retired probe-point count rides in
`evidence.coverage_retired_slots`.
Modules the fanotify drain staged also carry `first_loaded_by`:
`{exe, exe_unknown_reason, pre_attach_loads}`. `exe` is the loading
program's `/proc/<pid>/exe` link text (lossy UTF-8), read at event
receipt from the pid in the event pidfd's fdinfo and bracketed by
pidfd liveness, so an exited-and-recycled pid is never named; a
loader that exec'd a different program between the open and the read
can be named by its new image, and one-shot loaders usually exit
first and read unknown instead. `exe_unknown_reason` is exactly
`loader exe link unreadable` in those cases. Exactly one of the two
is non-null. A file first staged at capture end publishes the same
record explicitly unattached (no objects, no watch). `pre_attach_loads` is a saturating u64
count of distinct loader processes observed opening the file before
it staged; loads between staging and attach are covered by the
module's unobserved window, not this count, and the count is not a
bound on missed calls. The key is absent, never null, on every module
no learn event staged. No PID number is carried. The
pause-gate proof ships for owned `run` only: `[]` appears on a pre-armed
module only when every declared probe attached at or before the barrier
release while the child was barrier-held from its start — the spawn barrier
from start to release, then the pause gate's frozen first hold (continuous,
both bounds clocked, every member stamped, every first-stamp at or before
the release) — and the window stays in every other capture, including any
declared stamp dated after the release (the child may run its command
before the first *verified* pause stop). The
ordering-evidence proof ships for `profile` and `trace` (`--pid`, `--cgroup`,
`--system`; detailed and `--mode metrics` policies): `[]` appears on a
pre-armed module exactly when the mapping-instant witness finalized `Clear`
for the object's slot with its hooks active strictly before the scope start,
the witness fd matching the pin's held fd, and the finalize walk starting
after the declared set's attach instant. `run` carries no ordering-evidence
proof (the witness is inert there; owned holds keep the pause-gate proof),
nor does inventory; the window stays wherever any condition refuses. The
empty list asserts only the pre-attach span; a later loss still discloses on
`watch` (`ended_by: health_loss`) without reopening it.

## Module-only discovery mode

`--module-only <provider.so>` (profile/trace/run) pins exactly the listed
provider files and runs no automatic process scanning. The evidence
carries the additive sibling key `discovery_mode: "module-only"` beside
`scan_ms` (which reads `0`); the key is absent for ordinary scanning
captures. Only the listed inodes are observed: a same-path copy under
another mount or inode, a function resolved through a runtime table or
getter rather than the file's proved exports, and every unlisted
provider are outside the capture and stay unknown, not zero. Listed
modules keep the literal `uncorroborated` corroboration label (no scan
ran). The `discovery_uncorroborated` count carries a listed module
exactly when it has no real attach proof — a witness-ordering
proof (`profile`/`trace`) or a pause-gate proof (`run`),
each published as the explicitly empty `unobserved_windows` list —
and such a module also files one named `modules_skipped` gap at
capture end, so unproven pre-attach coverage reads `PARTIAL` under
both causes. A missing window is not a proof in this mode. When
every module is a proven pure-prearm module, the scan-dependent
loader parts (hits, initial-set timing and capture) do not gate the
`loader_discovery` cause; `state_read_failures`, unavailable loader
strategies and `dlopen_return` always gate it. There is no carve for
`semantic_unverified_slots` (published as the plan's honest count,
with attribution withheld while nonzero) or for `interface_selection`
(unresolved exports gate in every mode).

## Copy-up layer marker on `evidence.discovery[]`

When a capture observes an overlayfs copy-up pair — the same merged path
mapping two kernel files, the stale pre-copy-up lower file and the fresh
upper file, with the kernel VMA witness proving which mapping runs which
bytes — `discovery[]` carries one row per file. Both rows publish the
merge path and the shared merge-view key `{dev, ino}`; `sha256`
and `build_id` are read from each row's own file, and only the
lower file's row carries `"layer": "pre_copy_up"` — digest and
layer tell the two rows apart whenever the copy-up changed a byte.
A copy-up that changes no bytes still admits the pair on the
pre-copy-up marker alone: the two rows then share path, key,
digest, and build id, and differ only by `layer`. The key is
absent on every ordinary row. `functions[].module` joins to either
row by identity, so stale-mapping calls count on the lower edge and fresh
calls on the upper edge. `capture.modules[]` stays the identity-only
projection and carries no `layer` key. The lowerdir host paths that
produced the lower candidates are never published. Verbose text marks the
lower file's function rows `(file before copy-up)`; concise text shows
the same counts unmarked.

## Residual additions: terminal verdict, override, handoff, environment, PID namespace

These fields are always present in every v3 profile, v3-metrics, and terminal
trace evidence object. Historical documents predate them (see Migration).

- `drain_proven` (boolean) is the terminal-drain settlement latch. It is
  true only when the Detailed stop gate proved quiescence (no admitted BPF
  callback still running), the terminal drains read to the ring positions
  observed at that point (EVENTS and DISCOVERY for profile and trace;
  DISCOVERY only for v3-metrics, whose counts come from maps finalized
  behind quiescence), no drain saw a record past them, and the
  build is x86_64 (owner ruling B, 2026-09-25); other architectures keep it
  false. The producer's terminal seal forces `PARTIAL` while it is false, and
  the oracle refuses any `COMPLETE` without it.
- `stop_quiescence` is `{state, post_q_events, post_q_discovery}`, the
  terminal stop gate's outcome the latch is derived from. `state` is
  `proven` (quiescence observed), `unproven` (the 5 s stop budget expired
  first; stderr names `QuiescenceUnproven`), or `not_reached` (no terminal
  stop gate ran). `post_q_events` / `post_q_discovery` are true when the
  EVENTS / DISCOVERY ring held a record past its quiescence position — an
  ungated writer, also named on stderr; either keeps `drain_proven` false
  and only occurs with `state: proven`. A v3-metrics capture does not drain
  EVENTS, so its `post_q_events` is always false.
- `verdict_detail` is exactly `clean_proven` (no gap, latch set),
  `clean_but_unproven` (no gap, latch unset — the terminal `PARTIAL` with
  nothing concrete behind it), `attribution_only` (counts are exact; only a
  name, owner, mechanism, or semantic interpretation is withheld — for
  example every scan-found slot is count-only), or `concrete_gap` (an
  observation loss or degraded semantics forced `PARTIAL`). It is a function
  of `gap_classes` alone. Clean, names-withheld, and lossy runs no longer
  share one signal; `completeness` is `PARTIAL` for all but `clean_proven`,
  which is `COMPLETE`.
- `gap_classes` is `{observation, attribution, semantics, open_calls,
  settlement, stdout_data_sink}`. Each of the first three is `{status,
  causes}`: `causes` lists, in a fixed order, the evidence fields that put the
  class in that status (a dotted name such as
  `scheduling.sink_dropped_bytes` names a nested field; `interface_selection`
  names a selection coverage loss; `loader_discovery` a live-loader timing or
  strategy gap). `observation` is `exact` or `lossy`: a call or record could
  be missing, or a count could be wrong. `attribution` is `attested` or
  `withheld`: `semantic_unverified_slots`, `aliased`, `module_ambiguous`,
  `module_unresolved_slots`, `unregistered_mechanisms`,
  `discovery_conflicts`, `discovery_uncorroborated`, or a
  `selection_count_only` tuple. `semantics` is `complete`, `degraded`, or
  `not_applicable` (no slot carries semantics). `open_calls` is
  `in_flight_at_end`; for now a nonzero value is also an observation cause,
  because an entry whose return never arrives cannot yet be told apart from
  a lost return. `settlement` is `proven` or `unproven` (`drain_proven`).
  `stdout_data_sink` is true only for a trace written to stdout (no `-o`):
  only then are `scheduling.sink_dropped_bytes` an observation loss; a
  profile, metrics, or `-o` capture's stdout carries display frames only,
  and its drops are stated but are not a gap. A NULL function-table entry
  (`skipped` reason `null pointer`) is never a cause: a NULL pointer cannot
  be called, so no call is missed through it. The release oracle recomputes
  every class and `verdict_detail` from the counters and refuses a document
  that disagrees.
- `semantic_unverified_slots`, `unprotected_live_windows` (0 or 1: a live
  loader or export window no confirmed pause owner protected, inferred from
  an unaccounted loader hit — `loader_discovery.hits` above `benign_hits` —
  and `pause` other than `sigstop`), and `module_unresolved_slots` (the
  number of `functions[].module_unresolved` rows) are the three verdict
  inputs that were previously unpublished.
- `module_unresolved_counted_slots` is present if and only if some of those
  rows counted nothing: it is the number of rows that counted a call or an
  entry. The `module_unresolved_slots` cause then follows this number, because
  a row that counted nothing withholds no name.
- Static detach history uses the existing `skipped` record with name
  `discovery subject` and one of two fixed reasons: `static probe coverage gap
  incomplete` or `static probes detached and exact pairs reattached`. The first
  includes open or clock-unknown intervals; the second requires all affected
  exact pairs and comparable clocks to have completed. Both retain observation
  loss through the `skipped` cause after recovery. They carry no missing-call
  count or per-provider/per-call interval and do not change
  `unprotected_live_windows` or define a previously unknown `attach_gap_ms`.
- `uretprobe_override` is `null` when the hazard preflight proceeded clean,
  else `{flag, reason}`: the exact `--allow-uretprobe-on-confined-target`
  flag plus the preflight's reason for requiring it. Disclosed, never a
  verdict gap.
- `handoff_child_pid` is `null` except in a `run` document whose owned child
  was handed back alive, where it names that PID. It agrees with
  `child_still_running` exactly (`Some` if and only if still running) and is
  `null` in every `--pid`/`--cgroup`/`--system` document. The operator's own
  child, nameable so exit 0 never leaves an orphan unnamed.
- `p11scope_env` is the active value of every capture-visible `P11SCOPE_*`
  switch: `{name, effect, value}` objects, `value` `null` when unset.
  Absent means the narrow default.
- `pid_namespace` (DR-K8S-1/2) names which PID namespace numbers which
  PIDs, as exactly `{observer, kernel_pids, proc_pids}`. `observer` is
  `initial`, `nested`, or `unknown`: the observer's own PID namespace,
  read from `/proc/self/ns/pid` (initial means the fixed
  `PROC_PID_INIT_INO` inode; an unreadable or malformed link is `unknown`,
  never `initial`). `kernel_pids` is always `initial`: PIDs the kernel
  reports (trace `pid`/`tid`) are initial-namespace PIDs. `proc_pids` is
  `observer` when the mounted `/proc` numbers processes in the observer's
  own namespace (`/proc/self` is `getpid()` and `/proc/<getpid()>/status`
  `NSpid` is exactly `getpid()`), else `foreign` (for example `nsenter -m`
  without `-p`, or `unshare --pid` without `--mount-proc`): PIDs read from
  `/proc` (`--pid`, `run`'s child, `handoff_child_pid`, discovery subjects)
  are in that numbering. The two agree exactly when `observer` is `initial`
  and `proc_pids` is `observer`. Any other `observer` is the observation
  cause `pid_namespace`, and `proc_pids: foreign` the cause
  `proc_namespace_mismatch` (both `lossy`, `concrete_gap`): live discovery
  keys on kernel PIDs that cannot be resolved through `/proc`. A PID-scoped
  capture never reaches a document there: it is refused with
  `pid-namespace-mismatch` (see `docs/usage.md`, PID namespaces).

## Row identity and export linkage

Every `functions[]` row carries `target` (`{object: {dev, ino, sha256} |
null, file_offset}`, the exact function the row counts) and `ordinals` (sorted
`{table_file_offset, ordinal}` positions reaching it). Several rows may read
`["unknown"]`; `target` tells them apart, and `ordinals` discloses when several
positions share one target. `discovery[].tables[]` adds the linkage value
`exports` and the `exports_agreeing` count (see the v2 document's `tables[]`
and `functions[]` rows). Export linkage presents standard names only: scan-found
slots stay semantics-unverified and count-only whatever their linkage.

Every `functions[]` row whose names stayed `["unknown"]` carries
`unnamed_reasons`: the sorted, deduplicated reasons its contributors'
labels are unpresentable, from the closed vocabulary
`heuristic_table` (a scan-decoded table with no interface linkage,
live return, manifest, or export proof — the only way a scan target
is unauthorized) and `selection_without_standard_proof` (a manifest
selection table no exact-standard v3 query proved; counted, but its
positions are not standard names). The key is present exactly on
unknown rows (absent, never null or empty, on named rows): an
authorized name displaces both `unknown` and its reasons. Earlier
documents predate the key — v2 documents never carry it, and v3
documents written before 0.7.1 are indistinguishable from current
ones — so consumers accept its absence on unknown rows too. Like
`initialization`, this is a v3-additive disclosure that introduces no
new schema revision: the `functions[]` item shape stays open and the
key stays optional.

## Initialize claim on `functions[]` rows

Every `functions[]` row that names `C_Initialize` and has at least one
positively counted return carries an optional `initialization` object,
rendered in both the profile and metrics lanes under every counter mode
from the row's own `rv_counts` at render time — no new read, no new
retention:

- `outcome` is the outcome class over that row's completed calls: `ok`
  (every counted return was `CKR_OK`), `already_initialized` (every
  counted return was `CKR_CRYPTOKI_ALREADY_INITIALIZED`), `error` (every
  counted return was anything else, `CKR_PENDING` included — the outcome
  vocabulary has no pending word), or `mixed` (more than one class
  occurred). Zero counts assert nothing observed and are ignored.
- `potential_provider` is present and `true` exactly when at least one
  completed call returned `CKR_OK` or
  `CKR_CRYPTOKI_ALREADY_INITIALIZED`: the row's module answered as an
  initialized Cryptoki at least once. It is a likelihood, never proof of
  provider identity — a stub that returns `CKR_OK` qualifies — and it
  carries no operator attestation.

The claim is row-scoped: an aliased row that names `C_Initialize` among
its names reports the row's own outcomes without splitting counts into
guessed per-name shares. Rows that do not name exactly `C_Initialize`,
and Initialize rows without positively counted returns, omit the key
(absent, never null or false): absence means Initialize was not
observed on that row (unknown, per OD35). The live function table marks
qualifying rows `[init: <outcome>]`; the PROVIDER column beside it names the
row's file.

Like `selected_detail`, this is a
v3-additive disclosure that introduces no new schema revision: the
`functions[]` item shape stays open and the key stays optional.

## Return-code names on `functions[]` rows

Every `functions[]` row carries `rv_names`: the `CKR_*` names for the
row's `rv_counts` keys that have a registered name, keyed by the same
16-digit hex strings (`"0x00000000000000a0": "CKR_PIN_INCORRECT"`).
Unregistered (vendor) codes are absent from `rv_names` — their
`rv_counts` hex key is the verbatim rendering, never a guessed name.
`rv_names` is always present (possibly `{}`) in both lanes; it is
render-time presentation of the already-captured full-width `CK_RV`
values through the same lookup trace lines use. `rv_counts` is
unchanged, and like `initialization` this introduces no new schema
revision: the `functions[]` item shape stays open.

The live text report explains each row's ERR count the same way: an
`ERROR REASONS:` section after the function table lists one
`NAME: CKR_X xN, …` line per function with errors, in table order.
Concise text keeps the top three reasons by count with an `and N more`
tail; `-v` lists every distinct code. `CKR_OK` and `CKR_PENDING` are
never reasons. A function with errors but no error breakdown in
`rv_counts` (the return-value table read failed) reads
`NAME: N errors (return-code breakdown unavailable)`: a named gap,
never a stopped view. Captures without failures render no section.

## Totals over providers: `layer_totals` and `forwarding_layer`

Every provider keeps all its calls. A call that one provider passes on to
another is counted at each, and who made a call is not recorded.

Top-level `layer_totals` (always present in both v3 documents, metrics and
profile):

- `logical`: completed calls, returned errors and entries without a return
  over all providers. Each value is the sum of the same field over
  `functions[]`. With more than one provider this can be more than the calls
  the programs made.
- `forwarding`: always zero. Kept for readers of earlier documents, in which
  it held the calls of a proxy that `logical` left out.
- `made_by_recorded`: `false`. Says that the two fields above do not tell
  who made a call. Absent in documents from earlier versions.

Every `functions[]` row carries `forwarding_layer` (boolean, always present,
now always `false`). Readers that skip marked rows when they add up therefore
add every row. These are v3-additive disclosures that introduce no new schema
revision: the `functions[]` item shape stays open.

## Internal-call breakdown (`--count-internal-calls`)

With `--count-internal-calls`, every `functions[]` row carries
`internal_calls` (u64, zero included): the suppressed same-provider
firings at that target (nested internal calls folded at their outer
call, plus tail-jump continuations). Without the flag the key is
absent, never null or zero. `internal_calls` never enters `calls`,
`errors`, or any total: it breaks down firings the headline counts
already folded once, at the outermost entry. The per-row values sum
(saturating) to the same total the evidence key `nest_suppressed`
reports kernel-side; entry-only inventory lanes refuse the flag
because unpaired entries cannot nest.

Tail-wrapper recognition supports x86-64 wrapper encodings only;
ia32 has no separate decoding model. An ia32 tail wrapper can stay
unmarked; its counted wrapper can then remain open in
`in_flight_at_end` rather than completing as a continuation, and
later same-object entries can be suppressed under the stuck-frame
residual above.

Top-level `layer_totals` gains `internal` (`{"calls": N}`, calls only:
internal firings carry no error accounting) exactly when the flag is
on; absent otherwise. `layer_totals.internal.calls` equals the sum of
the rows' `internal_calls`, and it is never summed into `logical`. The machine schema shapes `functions[].internal_calls`
beside the other additive row keys; `layer_totals` itself stays
undescribed there (even `logical`/`forwarding` are prose-only), so
`internal` joins them in this document. Like the totals above, this is
a v3-additive disclosure that introduces no new schema revision.

## Per-provider mechanism counts

Every `mechanisms[]` row carries `by_module`: the row's `calls`/`errors`
partitioned by provider module, one entry per sole-owner module in
module-id order, each `{module: {dev, ino, sha256}, calls, errors}`.
`module` is the same reference `functions[].module` uses, resolved
through the document's discovery list.

Entries cover the attributed subset of the row: observations on slots
with no sole owner (unclaimed slots, or doubly claimed slots, which
are count-only and record nothing at all), or whose owner the
discovery list does not name, count in the row totals but in no entry —
entry sums never exceed the row. The error rule matches the row
(nonzero non-PENDING `rv`; PENDING diverts to the async queue
upstream and its completion is recorded once with the final `rv`),
so a fully attributed row partitions exactly. Each
entry takes one key from the capture's shared
semantic-state budget; a refused entry records nothing and counts the
usual `semantic_state_drops` gap.

The breakdown derives from two already-captured facts — the v1
mechanism ids and the slots' sole-owner attribution — with no new
capture; see the allowlist-v3 derived-count row. Metrics documents
carry no `mechanisms[]` and gain nothing here. Like the
forwarding-layer split above, this is a v3-additive disclosure that
introduces no new schema revision: the `mechanisms[]` item shape stays
open.

## Cgroup workload labels and missed grouping

Every `cgroups[]` row carries `workload` (string or null) and `unadmitted`
(u64), derived from two already-captured facts — the row's resolved cgroup
path and its counted calls — with no new capture. `workload` is the plain
label parsed from the resolved path only: `pod <uid> / container <id>` for
Kubernetes pods (systemd and cgroupfs drivers), `container <id> (<runtime>)`
for lone docker/podman/containerd/cri-o containers (`<runtime>` is
`docker`/`podman`/`containerd`/`cri_o`/`unknown`), the systemd unit for unit
paths, and the raw path verbatim for unknown shapes. It is `null` exactly
when `label` is. `unadmitted` counts the row's calls whose process missed
admission (including a zero identity cookie, a zero pid, a stale exec
generation, a full history registry, or a closed generation): a subset
of the row's `calls`, grouped per pod/unit in `-v` text. Rows whose
cgroup was removed before the report (exited pods under churn) resolve
from the path retained at first sighting within the row lifetime, while
each process was alive; a live cgroup always resolves live. Like the
per-provider split above, this is a v3-additive disclosure that introduces
no new schema revision: the `cgroups[]` item shape stays open. Historical
v2 documents lack both keys. The `-v` final frame renders the same rows as
a `Cgroups (N):` section; unknown paths degrade to `cgroup <id> (unknown)`
and kernel-dropped completions are named as unattributable, never grouped.
Workload labels are lexical cgroup-path hints, never orchestrator proof;
see the allowlist-v3 workload-label row.

## Kernel control evidence

`kernel_control` is always present in every v3 profile, v3-metrics, and
terminal trace evidence object. It is read from the native kernel control
cells at every snapshot and at terminal, and carries finite names and counts
only:

- `capture_halted` (boolean) is true exactly when `owner_poison` is non-empty.
  The in-kernel call-ownership accounting detected an inconsistency and every
  probe has refused capture since; nothing after that moment was counted.
- `owner_poison`: sorted, unique reason names from `bad_control`,
  `lookup_unknown`, `bad_record`, `delete_failed`, `bookkeeping_failed`,
  `refund_failed`, `classifier_failed`, `state_delete_failed`,
  `start_key_mismatch`, `start_count_mismatch`, `start_row_missing`,
  `directory_mismatch`, `unknown`. The last four name exactly which
  bookkeeping invariant failed and always accompany `bookkeeping_failed`.
- `owner_admission_failures` (u64): owner admissions refused (limit reached,
  invalid key, or collision).
- `identity_unavailable` (u64): process identities the kernel could not
  allocate or read. This includes every fork record dropped after the
  lifetime identity budget (262,144 tickets) is spent.
- `identity_budget_exhausted` (boolean): the lifetime identity budget is
  spent. Informational on its own; the refusals it causes are counted above.
- `root_affiliation_failures`: sorted, unique names from `bad_control`,
  `capacity`, `reserve_contention`, `create_failed`, `existing_child`,
  `bad_cell`, `exit_classifier`, `exit_delete`, `refund_failed`, `unknown`.

A halt, any nonzero counter, or any root failure name forces `PARTIAL` with
`verdict_detail` = `concrete_gap`. Historical v2-metrics documents predate
this object.

## Added `capture` fields

`capture.scope` is exactly `pid`, `cgroup`, or `system`, naming which scope
selected the capture (`--pid`, `--cgroup`, or `--system`). It carries no PID
number or cgroup path. `run` reports `cgroup` for its dedicated tree scope
and `pid` when it degraded to its exact child. The evidence object keeps
its closed exact key set; this addition touches the `capture` section only.

`capture.caller` names the pid-scope target: `{exe, exe_unknown_reason}`
with exactly one non-null — the `/proc/<pid>/exe` link text (lossy
UTF-8; non-UTF-8 bytes become U+FFFD) at attach time, or the
finite reason it could not be read. The attach-time read is re-read at
report time from the same target, each read bound to the target's
retained pin, so a recycled pid never misattaches an unrelated
program's exe. If the target execs mid-capture — proven only when the
executable file identity (device + inode of the exe) changed between
the two reads — `exe` keeps the attach-time program — calls it made
are never relabeled — and `exec_to_exe` names the end-of-capture
program; the stderr `target:` end note and the stdout `caller:` line
name both programs the same way. A pathname change alone is not an
exec: renaming or unlinking the running executable keeps the
attach-time name with no `exec_to_exe`. Per-program call counts are
not attributed: nothing says which program made which calls, at most
one transition is provable from the two reads (an intermediate program
reads as a single hop, and a re-exec of the same path is invisible),
and `exec_to_exe` is absent, never null, without a proven exec. It
is present if and only if the scope is `pid` with resolved caller
identity (a pid scope that resolved nothing emits no key; that arm is
test-only — production always resolves exactly one of the two for pid
scope); cgroup and system scopes emit no key (absent, never null),
since their counts are aggregate, not per-application. For a target in a container, the path is as the
container's mount namespace names it (for example `/usr/bin/python3`),
not the host's file; a deleted binary reads `<path> (deleted)`. No
PID number is carried: profile and metrics reports do not publish raw
PID/TID, so the operator's own target pid is named on stderr
diagnostics only. This is a v3-additive disclosure that introduces no
new schema revision.

## Completeness and terminal trace

Any truncation, uncovered provider, export status other than `present`,
`legacy_absent` or historical `required_absent`, count-only tuple, successful tuple with `none` authority,
nonzero descendant gap, nonzero rebuild gap, nonzero retired-coverage
slot count, or nonzero
`task_uprobe_link_losses`, `abi_refusals` or `nest_untracked` forces
`evidence.completeness` to `PARTIAL`. The ordinary terminal trace
`EVIDENCE` object carries the same profile-lane fields and rules, plus five
terminal-only keys: `privacy_mode` (string), `capture_aborted` (always
`null` on the normal path), `final_drain` (equal to `drain_proven`:
detaching perf links proves nothing about quiescence, only the stop gate's
proven quiescence does), `counters_available` (always
`true`), and `trace_truncated` (boolean). A truncated trace (`trace_truncated:
true`, from `--max-events` or the default event cap) is `PARTIAL` even when
`drain_proven` is true: the drain still counts the events past the cap, but
no line was printed for them. Its `gap_classes.observation.causes` then
include `trace_truncated` (so `verdict_detail` is `concrete_gap`). Individual
trace event lines never contain request/result selection data.

The v3 profile evidence object and v3-metrics evidence object each have a
closed exact key set. Unknown fields are rejected. Historical v2-metrics
documents retain their old closed key set and do not contain the new counter.

## Never-stop gap reasons

`evidence.skipped[]` gains three finite reasons (in addition to the v2 list).
Each record is `{name: "discovery subject", reason}` with `reason` exactly one
of:

- `manifest object unavailable`: one `--manifest` object could not be pinned
  (unreadable, changed during hash, identity-mismatched with no scanned
  replacement, out-of-segment offset, or over the shared byte budget). Good
  sibling objects still pin; the capture continues and reads `PARTIAL`.
- `prearm object unavailable`: one `--prearm-module` path could not be pinned.
  Good sibling paths still pin; the capture continues and reads `PARTIAL`.
- `discovery transport unavailable`: one live discovery-ring dequeue failed
  after a prefix was already pulled. The prefix is applied, the failure is
  counted here, and the capture continues to the next tick.

Reports made before 0.8.3 have `shared-overlay physical identity is uncertain; a
distinct byte-identical instance may be unobserved` where newer ones say that
provider files with the same bytes could not be compared. The schema accepts
both; the older text is not written any more.

Deep-scan selection gaps file under the discovery subject with one
finite reason (in addition to the v2 list and the three above).
The record is `{name: "discovery subject", reason}` with `reason`
exactly:

- `discovery deep-scan selection was capped; unselected processes may
  contain undiscovered providers`: the initial pass ran over the
  deep-scan cap and selected a rarity-ordered subset for deep
  scanning; same-shape processes share one examination. Live
  reconciliation passes file the same row when they hit the cap.
  The counts ride in `evidence.deep_scan_selection`, never in the
  reason, which carries no digits.

Gap-noise folds file under the discovery subject with four finite
reasons (in addition to the v2 list and the reasons above). Each
record is `{name: "discovery subject", reason}` with `reason` exactly
one of:

- `process exited mid-flight`: one of six mid-flight generation
  pairs — a short-lived process exited or changed while discovery
  was mid-read (candidate, inventory preflight, stale report,
  terminal record, or an unreadable member). Exact internal pairs
  only; near misses stay generic.
- `scan budget exhausted`: a work-ceiling stop, bare or wrapped in
  a scan refusal, whatever subject filed it. Function subjects keep
  their entry row instead — the fold never redacts a function name.
- `no unique attached loader context`: a provider whose loader
  context could not be uniquely attached. Distinct from the ceiling
  row: a different operator action.
- `a program changed its mappings each time p11scope read it, so a
  library was not looked at in that program; its calls may be missing`:
  up to 30 looks at the program were refused because its mappings changed
  meanwhile, or the capture ended before a look succeeded. Another process
  may have the same file hooked; then its calls are counted. The refusals
  themselves are the generic row.

One more discovery-subject reason names processes that exited while
discovery re-scanned their memory:

- `process exited during its memory re-scan`: a process whose
  `/proc/<pid>/mem` re-scan failed because it was exiting, and whose
  whole thread group was proven exited. Its PKCS#11 calls were still
  captured by the per-file probes; the row names the account. One row
  per capture whatever the process count. It is filed together with
  four evidence keys, present only then (absent, never null,
  otherwise), in the profile, trace (terminal record) and owned-run
  lanes; metrics captures file none (a proven exit stays silent, an
  unproven one keeps `discovery.scan_unavailable`, as in v0.7.2):
  `exit_rescan_processes` (u64, at least 1), `exit_rescan_calls`
  (their captured calls, `null` when any one count is unknown, as
  every count is when the EVENTS ring lost records),
  `exit_rescan_list` (at most 16 entries in pid order:
  `{pid, start_time, executable, calls, unscanned_mapping}`, plus
  `executable_unknown` exactly when `executable` is `null`:
  `"not_retained"` when the path was never sampled while the process
  ran, `"unreadable"` when every sample failed; `executable` is the
  `/proc/<pid>/exe` path the discovery engine read at the start of a
  memory scan of the process while it was live (never at admission,
  never in metrics), never read from the exiting process; `start_time`
  is the `/proc` start time in clock ticks or `null`;
  `unscanned_mapping` is true when the process held a provider
  mapping with no attached table, its scan's first maps read could
  not open, identify or read a mapped object, or it may have mapped
  one after its
  scan (a loader event of the pid at or after the scan, or a lost
  loader record), so its `calls` may undercount) and
  `exit_rescan_list_dropped` (entries past the limit). A proven exit
  with zero calls and every provider mapping attached files nothing.
  No `comm` or command line is published.
- `exit not proven at capture end`: a process whose memory re-scan
  failed as it exited but whose exit was still not proven by one final
  check at capture end. It keeps `discovery.scan_unavailable`
  (`gone`): its calls after the failed scan may be missing. One row
  per capture.

Folding renames rows, never drops them: JSON keeps one row per
underlying internal record. The text names each folded row with its
count and leaves folded rows out of the generic `discovery steps
unavailable` bucket.

Work-ceiling deferral gaps file under the discovery subject with one
finite reason (in addition to the v2 list and the rows above).
The record is `{name: "discovery subject", reason}` with `reason`
exactly:

- `capture discovery work ceiling reached; the interval's remaining
  work was deferred to the next interval`: a capture interval
  exhausted the renewing discovery work budget and deferred its
  remaining work to the next interval. Repeat filings dedupe to the
  same row, however many intervals exhaust; the exhaustion count
  stays behind the test-only `interval_exhaustions` counter, never
  in the reason.
- `tick deep-scan quantum exhausted; the tick's remaining views
  were deferred to the next tick`: a discovery tick exhausted its
  deep-scan quantum and deferred its remaining views — refreshed
  views awaiting rescans, or still-unadmitted newcomers — to the
  next tick. Newcomer-isolation deferrals (trials stopped when the
  quantum was spent) fold here too. Repeat filings dedupe to the
  same row. The pending and admitted counts stay in
  `evidence.scheduling.newcomer_queue`, never in the reason.
- `tick admission window exhausted; pending new processes were
  deferred to the next tick`: newcomers pending beyond the tick's
  admission budget, held at the admission window and deferred to
  the next tick.

Run-tree scope gaps file under their own subject. Each record is
`{name: "run process tree", reason}` with `reason` exactly one of:

- `process-tree members were still present when the command exited;
  their calls after the run end are out of scope`: the run ended while
  tree members were still present; they were handed back alive and
  their later calls are out of scope.
- `only the started command is observed`: the run cgroup could not be
  created, placed, or scoped, so the run degraded to its exact child.
  The failed step and I/O kind print on stderr; the report keeps the
  fixed reason.
- `handed-back descendants are unknown`: the run cgroup membership
  could not be read at run end.

Learned-file gaps file under their own subject. Each record is
`{name: "learned provider file", reason}` with `reason` exactly one of
the twenty-two reasons below:

- `a provider file was learned after its first use; its earlier calls
  were not observed`: the fanotify drain staged a provider file after
  its first loads already ran. Repeat stagings dedupe to this one row;
  the staged-file count rides in `evidence.learned_staged_files`, and
  each staged module names its first loader and opens-before-staging
  count in `first_loaded_by`.
- `file-learning events were lost; some provider files may not have
  been learned`: the drain queue overflowed, a drain tail was lost at
  shutdown, or the drain died unexpectedly. The loss count rides in
  `evidence.learned_event_loss`.
- `file learning reached its 32-file per-capture cap; further provider
  files were not learned`: later candidates were refused loudly. The
  refused count rides in `evidence.learned_cap_skipped`.
- `table learning reached its 32-module per-capture cap; further
  provider tables were not learned`: the run-persistent learned-table
  store (a second 32-entry budget beside the file store) was full,
  so a later provider's decoded tables were refused while its file
  may still have staged. The refused count rides in
  `evidence.learned_cap_skipped` together with the file-cap
  refusals; the row names which budget refused.
- `a learned provider's tables lost their pinned identity; its calls
  were not observed`: a run-persistent learned module could not be
  bound to a pinned file identity when a candidate was built, so
  its table calls went unobserved from then on. The file's own
  staging is unaffected.
- `the function table of a learned provider file was read late or not
  at all; calls through it to functions that are not exported may be
  missing before that`: file learning hooks the exported functions at
  once. The function table can lead to others. It is read from the file
  where the file tells it, and otherwise from a process that uses the
  file. Filed when such a scan found functions beyond the exports, or
  when none was made before the capture ended.
- `no program was seen receiving the function table of a learned
  provider file; calls through another table than the ones in the file
  may be missing`: the functions of the tables in the file are hooked.
  A provider can hand out another table that it makes while it runs.
  Neither the file nor a scan that finds the file's tables in memory
  tells that. Filed unless a getter was seen returning a table, when
  the file's tables lead to functions that are not exported or no
  process that uses the file could be scanned.
- `the search for function tables in a learned provider file used up
  its allowance before the end of the file; calls through a table it
  did not reach may be missing`: the allowance is 64 MiB and four times
  the bytes that the file occupies on its disk. Holes in the file and
  repeated readings of many relocations use it up.
- `a learned provider file has more relocations or function tables than
  p11scope reads from a file; calls of very short tools through its
  tables may be missing`: more than about a million filled-in words,
  four million relocations, four tables that no interface names, or 64
  tables or interfaces. A living process that uses the file is scanned
  as before.
- `file learning was unavailable; short-lived first loads of new
  provider files were not learned`: fanotify could not start, the
  drain thread could not spawn, or no filesystem could be marked —
  learning never ran. Ordinary discovery still ran; this names only
  the learning loss.
- `some filesystems were not marked for file learning, or a re-mark
  pass was still pending or could not start; short-lived first
  loads of new provider files opened only there were not learned`:
  the drain runs with active marks, but coverage was partial: a
  visible filesystem could never be marked — including one mounted,
  remounted or replaced at an already covered path after startup,
  whose earlier mark died with the old mount — or a periodic
  re-mark pass was still running from the previous period (over
  ~30 s) or could not start, leaving coverage unproven. First
  loads from the uncovered filesystems were not learned. Ordinary
  discovery still ran; this names only the learning loss.
- `a provider file was replaced or deleted before staging; it was not
  learned`: the drain proved a provider on held bytes, but the held
  file was unlinked (deleted, or replaced by a rename over its path)
  before staging, so it was refused instead of staged.
- `file learning was disabled by the operator; short-lived first loads
  of new provider files were not learned`: the operator set
  `P11SCOPE_DISABLE_FILE_LEARNING=1`, so the drain never started.
  Ordinary discovery still ran; this names only the learning loss.
- `file learning cannot see filesystems outside the observer's mount
  namespace; provider files opened only there were not learned`: the
  observer's mount namespace differs from pid 1's (for example a
  `--pid=host` container, or the host watching rootless podman), and
  filesystem marks are placed from the observer's own mount table
  only. In-namespace learning still ran.
- `a learned loader note never joined a planned row; its file is listed
  unattached`: the note's file never matched a planned object, so the
  terminal record lists it with the pin's own path and digest rather
  than folding it onto a live row.
- `a learned note key names more than one live file; the note is listed
  without file details`: the key is genuinely ambiguous, so no digest
  renders rather than risk naming the wrong file.
- `no live pin remains for a learned note key; the note is listed without
  file details`: the key's pins retired or were refused before
  publication, so the record names only the key and the note.
- `a provider file's tables extended past the proof's byte retention, so
  its exports could not be established; it was not learned`: the drain
  kept only the proof's byte retention and the scattered fallback could
  not establish the tables either. The unproven count rides in
  `evidence.learned_proof_gaps`.
- `a provider file's section and dynamic-segment views disagreed, so its
  exports could not be established; it was not learned`: the fetched
  tables' views disagreed, so the miss could not clear as a negative.
  The unproven count rides in `evidence.learned_proof_gaps`.
- `a provider file's exports witness faulted mid-walk, so its exports
  could not be established; it was not learned`: the witness faulted (a
  span truncated at its cap, or an unreadable name). The unproven count
  rides in `evidence.learned_proof_gaps`.
- `a provider file refused examination, so its exports could not be
  established; it was not learned`: gate refusals, parse failures, I/O
  errors, or torn reads. The unproven count rides in
  `evidence.learned_proof_gaps`.
- `a provider file exhausted the hash-work budget, so its exports
  could not be established; it was not learned`: the per-open
  hash-work budget ran out mid-proof. The unproven count rides in
  `evidence.learned_proof_gaps`.

No path, pid, or executable ever appears in these rows: anything else
filed under the subject redacts to the generic `discovery subject` /
`discovery unavailable` pair.

Metrics short-lived scope gaps file under their own subject, on the
metrics lane only. Each record is
`{name: "metrics short-lived scope", reason}` with `reason` exactly:

- `providers loaded only by short-lived processes are not attached in
  metrics mode (no file learning)`: the metrics capture lost
  short-lived processes, and metrics never arms file learning, so
  providers mapped only by those processes were never attached. Filed
  once per capture, only when `evidence.pid_descendant_gaps` exceeds
  `evidence.pid_descendant_gaps_admitted` (a nonzero never-observed
  remainder); a metrics capture that scanned every short-lived
  mapper attached its providers through the scan and files no row,
  while still reading `PARTIAL` through the gap cause itself.
  Profile, trace, and owned-run captures never file it (they learn
  with their own rows). The gap count rides in
  `evidence.pid_descendant_gaps`, and the row forces `PARTIAL`
  through the `skipped` observation cause beside the gap cause
  itself.

Counting-coverage retirements file under their own subject. Each record
is `{name: "counting coverage", reason}` with `reason` one of:

- `counting probes were retired mid-capture; calls in the retire
  window were not observed`: a mid-capture global retirement detached
  live attached counting probes with no same-apply reattach, and a
  mapper of the object may have remained (a parked retirement, whose
  every scanned mapper exited or provably left the scope, files this row
  when a live process is later seen mapping the module). Repeat
  retirements dedupe to
  this one row; the distinct retired probe-point count rides in
  `evidence.coverage_retired_slots`, and each module's retire intervals
  ride its records' `coverage_retired` unobserved windows: at most 8 per
  module; a retire after the module's last window closed folds into the
  last one when 8 are already held, and counts in the record's
  `coverage_retired_folded`.
- `a provider file was rewritten during the capture; calls just after the change can be counted under the old file, and calls after its hooks were taken off were not counted until its new bytes were hooked`: the bytes of
  a hooked provider file changed in place. Its probes were taken off when
  that was seen, and the file was read again as a new one; its calls from
  then on have a record of their own. A file whose new bytes show no
  complete function table gets no probes.
- `a provider file was rewritten during the capture and --module-only hooks no file again; its calls from then on are not counted`: the file is not
  read a second time in this mode.
- `a provider file changed during the capture and its bytes were not read again; its hooks stayed, and calls since the change may be calls of other bytes`: only its times or its
  mode are known to have changed.
- `a program loaded a changed copy of a provider file while another program still used the file from before; both have one number, and calls through one of them were not counted`: a container
  changed the times or the mode of its library, which copies the file. The calls of the programs that had it before are counted on.
- `a provider file was rewritten again and again; its new bytes were read
  only after a pause of up to 60 seconds, and calls in the pause were not
  counted`: each further rewrite within a minute doubles the pause before
  the file is read again.

Owned-pause arm failures file under their own subject. Each record is
`{name: "owned pause", reason}` with `reason` exactly:

- `the pause arm failed before the first epoch; the owned child ran
  without pause protection`: the pause coordinator refused an arm
  (the owned generation changed before the arm) and the run
  continued unpaused. Arm-write and ARMED-readback failures disclose
  via `evidence.pause_partial` and `pause_diag` without this row.
  The failed arm's count rides in `evidence.pause_partial`; the row
  names the protection that was missing, never a call count. Repeat
  filings dedupe to this one row.
- `the release after a failed pause arm could not be proven; the
  owned child may have waited stopped`: a release signal after a
  failed pause arm failed while the owned child was alive or its
  liveness was unreadable, so the child may have waited stopped
  until a later retry released it. The debt retries on later
  passes while the child lives, up to three consecutive failures,
  then ends the capture with a lifecycle error instead of leaving
  the child stopped; the escalation adds one `pause_partial`. If the
  child exits first the debt settles silently and the row stands as
  the record of the unproven window.
  The final cleanup probes liveness and resumes once for any debt
  still owed. A release against an already-gone child is moot and
  files nothing. Repeat filings dedupe to this one row.
- `the owned pause was withdrawn without proof that no hook had used it
  (WHY); the owned child may have been stopped and was resumed`, where
  WHY is one of `a stop was seen on the child`,
  `the state of the child could not be read`,
  `running hooks could not be waited for`,
  `the key could not be removed`,
  `the key was missing or unreadable`
  or `the result of the arm is not known`: a pause cycle
  failed while its authorization was live, and the authorization was
  removed, or lost, while a hook could still use it. A stop that landed
  in that instant leaves no trace, so none is claimed; the child is
  resumed in every case. Each occurrence counts in
  `evidence.pause_partial`; the row itself is filed once for each WHY.

Run first-map stop gaps file under their own subject. Each record is
`{name: "run first-map stop", reason}` with `reason` exactly:

- `the run first-map stop was unavailable; descendants ran without
  first-map protection`: the standalone member-stop object (or its
  watchdog) could not start, so run-tree descendants mapped
  executable files without stopping for provider attach. The run
  still learns later mappers' files; the row names the protection
  that was missing, never a guessed call count. Repeat filings
  dedupe to this one row.

`evidence.run_tree_handed_back` (integer, `run` documents only, required
there) counts the handed-back survivors: measured zero when the tree
retired cleanly. It is annotation only — the paired `run process tree`
skip carries the verdict through the `skipped` cause, like every other
non-null-pointer skip.

Owned-handoff gaps file under the failed step and their own gap subjects.
When an owned startup step fails after probes attached, the partial report
names the step in one record — `{name, reason}` with `name` exactly one of
`pause arm`, `exec handoff`, `post-release pause revalidation` and `reason`
exactly one of:

- `the owned startup step failed before the capture loop; the report holds
  what was captured up to the failure` (profile and metrics documents)
- `the owned startup step failed before the capture loop; the trace holds
  what was captured up to the failure` (trace `EVIDENCE`)

Every drain and read failure behind the handoff files beside it under its
own subject, with `reason` exactly the paired sentence:

- `{name: "provider identity", reason: "the terminal identity recheck
  failed; provider sameness is unproven"}`
- `{name: "original root tail", reason}` with `reason` exactly one of
  `the reaped child's tail could not be retired; its events may be missing
  or double-counted`, `the reaped child's tail drain was cancelled; its
  events are unproven`, `the reaped child's tail drain failed; its events
  are unproven`, `the reaped child's tail drain reached its deadline; its
  events are unproven`
- `{name: "events drain", reason}` with `reason` exactly one of
  `the terminal event drain failed; calls past the failure are unproven`,
  `the EVENTS reader could not be opened; calls are unproven`
- `{name: "counter collection", reason: "the terminal counter read failed;
  counts are unproven"}`
- `{name: "ring loss report", reason: "the ring-loss line could not be
  emitted; loss is unproven"}` (trace only)
- `{name: "kernel evidence", reason: "the terminal kernel evidence read
  failed; loss is unproven"}` (trace only)

Counts are array lengths; no path, PID, or error chain leaves diagnostics.

`evidence.pause_unavailable` (integer, required, default 0) counts `--pause
always` degrades that collected unpaused instead of aborting. Each forces
`PARTIAL` via the `pause_unavailable` gap cause; `evidence.pause` reads
`partial` when either `pause_partial` or `pause_unavailable` is nonzero.

`evidence.pause_engine_incomplete_retirements` (integer, required, default
0) counts `--pause auto` chains that retired after four straight
engine-incomplete cycles. Each retirement is already one counted
`pause_partial`; the count is a subset annotation (never above
`pause_partial`), so JSON consumers can tell a retired chain from
scattered partials.

`evidence.pause_refused` (string, optional, absent unless a pause
lifecycle failure ended the run) names why the pause did not hold:
`interrupted` when an operator stop landed while protection was active,
`refused` when the protection could not be completed. It is an
annotation beside the pause lattice, never a member of it: it adds no
gap cause of its own (the failed cycle already counts one
`pause_partial`, and the failed loop adds the `capture loop` gap), and
it never changes the `pause` label. A stop-cancelled `auto` cycle that
hands back to a signal end is not a refusal and leaves the key absent.
This is a v3-additive disclosure that introduces no new schema revision.

`evidence.snapshot_failure` (string, optional, absent unless the
terminal published without any aggregate snapshot) names the read that
never landed, in the `counter_collection` failure vocabulary plus the
two legacy read steps (`legacy_slots`, `legacy_kernel`) and the
untyped-collection fallback (`unavailable`). The document then carries
an empty `functions` array — aggregate zeros are unknown, not measured
— and forces `PARTIAL` via the `snapshot_failure` gap cause with
`verdict_detail: "concrete_gap"`; no `counter_collection` object
accompanies it (no read was ever accepted), while the legacy path
carries its all-unknown `legacy_collection` object. This is a
v3-additive disclosure that introduces no new schema revision.

## Migration

Consumers must migrate live profile dispatch from
`p11scope/observed-profile/v2` to
`p11scope/observed-profile/v3` and validate the closed shapes, bounds,
enums, ordering, references, and result/authority relations above. Historical
v2 profiles remain historical. Metrics consumers must dispatch live output on
`p11scope/observed-profile/v3-metrics`; historical
`p11scope/observed-profile/v2-metrics` documents remain readable as a
separate compatibility shape. That shape predates — and therefore lacks —
`task_uprobe_link_losses`, `abi_refusals`, `nest_untracked`,
`semantic_history_drops`,
`scheduling`, `active_slots` (U-14), the six residual fields above
(`drain_proven`, `verdict_detail`, `uretprobe_override`, `handoff_child_pid`,
`p11scope_env`, `pid_namespace`), and `stop_quiescence`.

A machine-readable JSON Schema for live v3 documents ships beside this file
(`observed-profile-v3.schema.json`); it pins the closed evidence key sets
per lane, the required enums, and the `lane` discriminator. It is a
consumer aid: the release oracle (`scripts/check-capture-evidence.py`) is the
enforcement behind it, and `tests/python/test_schema_json.py` keeps the two
in agreement.
