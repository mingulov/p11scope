<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# `observed-profile.json` schema v2

Current schema identifiers:

- profile: `p11scope/observed-profile/v2`
- metrics: `p11scope/observed-profile/v2-metrics`

The safe-policy implementation landed before publication, so `v1.3` and
`v1-metrics` were internal corrective-tree waypoints that no consumer ever
received. The published migrations are therefore **v1.2 → v1.4 → v2** and
**v0-metrics → v1.1-metrics → v2-metrics**; nothing observes a v1.3 document.
Schema identifiers are opaque exact dispatch keys — the apparent major/minor
spelling grants no compatibility, and a consumer must dispatch on the exact
string.

Both documents carry `capture.privacy_mode`, naming the policy that produced
them: `allowlisted` (the profile/trace default), `aggregate-only` (the only
metrics policy, which reads no call arguments at all), or
`unsafe-unvalidated-metadata`. The policy is fixed in the eBPF object before
attachment and its maps are frozen, so the label describes kernel behavior
rather than a userspace intention.

A capture no longer needs a manifest at all: it discovers providers by reading
the target's own mapped memory. `p11scope-manifest/4` remains a separate,
**optional** discovery *input* schema produced by the offline helper
`p11scope-discover`, for a provider whose table the scan cannot read. It keeps a
GNU build-ID when present and the whole-file SHA-256 that the observer matches
against the pinned object at attach; the schema still carries the
`provenance_objects` closure recorded by earlier versions, which the observer
reads only for the `{device, inode}` an object had when it was recorded, never
for authorization (Productization Slice 1a).

## Data authority

- `functions` comes from aggregate BPF maps (`STATS` and `RV_COUNTS`). These
  maps are the call-count authority and are not subject to ring-buffer loss.
- `mechanisms`, `sessions`, `logins`, `templates`, and `cgroups` come from the
  event stream and semantic state machine. Any event/state loss is reported in
  `evidence` and makes the affected profile `PARTIAL`.
- The mechanism registry selects only the small parameter-shape allowlist. It
  never adds, removes, or renames an observed mechanism id.

Do not derive function totals by summing mechanism totals: one initialized
operation can cover several later function calls, and a capture can start in
the middle of an operation.

## Capture-lifetime facts, not a live view

`capture.modules[]`, `evidence.discovery[]`, `evidence.table_entries`,
`evidence.slots`, `evidence.attached_probes`, and the per-row aggregate
ownership in `functions[]` are **accepted facts about the whole capture
window**. They say what this capture discovered, planned, attached, and
attributed at some point between `capture.start` and `capture.end`.

They are **not** a statement that any of it is still live when the document is
written. A target can exit, a mapping can be unmapped, a pinned object can be
released, and a process view can be retired; none of that removes what was
already accepted, and none of it is re-derived from the topology that is active
at render time. A capture whose target exited normally therefore still names
its providers, still reports the entries it decoded and the slots it allocated,
still reports the endpoints it attached, and still attributes its counts to the
modules that owned them — and the ordinary exit is not itself a discovery loss,
a reconciliation, or a reason to drop history. The same rule governs the live
and terminal on-screen headings: they name the providers this capture accepted,
never the ones currently mapped, so "no modules discovered" can only mean a
capture that never accepted one. When refused providers were found but none
attached, the heading reads "none attached (N found, refused)"; a proxy
closure still awaiting publication reads like nothing mapped yet, so the
heading stays "no modules discovered" for it.

A consumer that needs to know what is live now must observe now; this document
answers what was observed, not what remains. `evidence.active_slots` is the one
exception: it is read from the plan's current active set at render time, so it
does say what remains active in the plan. It reaches 0 for a scan-only `--pid` capture
once the target has exited (every key an unpinned object loses retires
together; a manifest-attested object can stay planned and active on its own),
and shrinks independently on a failed live attach or replacement, or a lost
process generation — see `active_slots` below.

## Semantic-join authority

`scan` is bounded heuristic discovery, not semantic acquisition. A
`manifest` is explicit operator attestation under the Slice 1b-1 contract.
`hash-pinned` authorizes object bytes and offsets only; it does not make a
discovered table semantically authoritative.

`corroborated` summarizes whether a comparable `agreed` or `conflict` outcome
was recorded for the final module. Consumers use the exact
`corroboration[]` outcome array for decisions. Scan-only rows are aggregate
observations and never semantic joins. A conflict module is wholly ineligible
for semantic joins in v2. A public fallback record cannot distinguish a module
fallback from a dependency fallback, so it never restores semantic eligibility.

Count-only is a reduction in provider-memory reads and adds no allowlisted
field. Metrics therefore exposes aggregate calls, return values, and latency,
not descriptor-selected semantic state.

## Top-level objects

Profile mode always emits:

```json
{
  "schema": "p11scope/observed-profile/v2",
  "capture": {},
  "evidence": {},
  "functions": [],
  "mechanisms": [],
  "sessions": {},
  "logins": {},
  "templates": { "note": "...", "operations": [] },
  "cgroups": []
}
```

Metrics mode emits only `schema`, `capture`, `evidence`, and `functions`.

## `capture`

| Field | Type | Meaning |
| --- | --- | --- |
| `start`, `end` | RFC3339 UTC string | Capture window. |
| `mode` | string | `profile` or `metrics`. |
| `kernel` | string | Kernel release used for the capture. |
| `ring_bytes` | integer | Effective EVENTS ring-buffer size in bytes (`--ring-bytes` or default). |
| `drain_interval_ms` | integer | Effective capture-loop tick in milliseconds (`--drain-interval-ms` or default). |
| `modules[]` | array | One entry per discovered module. A capture can observe more than one provider in one process. |
| `modules[].path` | string | The pathname the source that found it saw. **Not an identity, and not necessarily openable by the observer**: for a module the memory scan found, this is a path in the *target's* mount namespace, which may name a different file — or none — on the host. |
| `modules[].dev` | `[major, minor]` | Two unsigned 64-bit integers: the device of the object, as `/proc/<pid>/maps` renders it. |
| `modules[].ino` | integer | Nonzero unsigned 64-bit inode of the object. |
| `modules[].sha256` | string or `null` | Whole-file digest as exactly 64 lowercase hexadecimal characters, taken once at pin time. `null` — never `""` — when nothing pinned the object, so no digest was ever taken; that module was discovered but never authorized, and the capture cannot have probed it. |
| `modules[].build_id` | string or `null` | GNU build-id when the object carries one. |

`capture.modules[]` is a projection of `evidence.discovery[]` in the same order,
and is the identity `functions[].module` refers to. Both current schemas use the
same `capture.modules` shape.

## `evidence`

Discovery and attachment:

| Field | Meaning |
| --- | --- |
| `table_entries` | Function records discovery decoded across every walked surface, with the same exact target occurrence deduplicated across sources. |
| `slots` | Unique `{object, file_offset}` targets allocated over the whole capture. The plan is append-only — a slot is never reused within a capture — so a retired target (an exit, a failed attach or replacement, a lost generation, or a provider restart) still counts here; this number only grows. |
| `active_slots` | The plan's active-slot count when the report is written — a current-state fact, not capture-lifetime history like every other field in this table. Mirrors the plan's active set, not a count of kernel links. It is 0 after an ordinary exit of a scan-only `--pid` target (a manifest-attested object can stay planned and active on its own), and shrinks independently on a failed live attach or replacement, or a lost process generation. `slots - active_slots` is not a churn count: it mixes all of those causes and must not be read as "N restarts". |
| `attached_probes` | Successful probe attachments; two per fully attached slot. |
| `attach_failures` | Per-slot attachment errors. |
| `aliased` | Name groups that share one address and therefore one count. |
| `skipped` | Everything discovery could not use, at every granularity it works at. **Entries**: a NULL table slot, an entry whose object could not be pinned, an unresolvable manifest record. **Objects**: a mapping with no usable pathname, exports that could not be read, an object over the byte caps, an incomplete snapshot, or a provider with no decoded file-backed table. **Processes and scope**: a process or cgroup subtree that could not be scanned, and the `MAX_SCAN_PIDS` cap. Such a skip may be the only record of a provider that was never decoded. Identical internal losses are deduplicated before rendering; two different losses remain two records even if sanitization gives them the same public pair. The public `{name, reason}` is finite: `name` is an exact standard function, the gated `unknown` of a null slot in an unlinked table, or `discovery subject`, or (run-tree scope gaps only) `run process tree`, or (learned-file gaps only) `learned provider file`, or (metrics short-lived scope gaps only) `metrics short-lived scope`, or (owned-handoff gaps only) the failed step (`pause arm`, `exec handoff`, `post-release pause revalidation`) and the six gap subjects (`provider identity`, `original root tail`, `events drain`, `counter collection`, `ring loss report`, `kernel evidence`); `reason` is exactly `null pointer`, `function entry unavailable`, `function table unavailable in file-backed data`, `provider files with the same bytes could not be compared by the kernel; a call may be counted at more than one of them`, `physical identity is ambiguous; the collision group was not attached`, `unsupported function-table version; the scanner does not walk this layout`, `static probe coverage gap incomplete`, `static probes detached and exact pairs reattached`, `capture process-view capacity was exhausted; remaining generations were not scanned`, `discovery deep-scan selection was capped; unselected processes may contain undiscovered providers`, `loader context capacity 256 is exhausted`, `loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused`, `a deferred loader memory scan exceeded the bounded loader-context ledger`, `the bounded loader-arm catch-up ledger was full`, `capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval`, `tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick`, `tick admission window exhausted; pending new processes were deferred to the next tick`, `manifest object unavailable`, `prearm object unavailable`, `discovery transport unavailable`, `process exited mid-flight`, `process exited during its memory re-scan`, `exit not proven at capture end`, `scan budget exhausted`, `no unique attached loader context`, `a program changed its mappings each time p11scope read it, so a library was not looked at in that program; its calls may be missing`, `process-tree members were still present when the command exited; their calls after the run end are out of scope`, `only the started command is observed`, `handed-back descendants are unknown`, `a provider file was learned after its first use; its earlier calls were not observed`, `file-learning events were lost; some provider files may not have been learned`, `file learning reached its 32-file per-capture cap; further provider files were not learned`, `table learning reached its 32-module per-capture cap; further provider tables were not learned`, `a learned provider's tables lost their pinned identity; its calls were not observed`, `the function table of a learned provider file was read late or not at all; calls through it to functions that are not exported may be missing before that`, `no program was seen receiving the function table of a learned provider file; calls through another table than the ones in the file may be missing`, `the search for function tables in a learned provider file used up its allowance before the end of the file; calls through a table it did not reach may be missing`, `a learned provider file has more relocations or function tables than p11scope reads from a file; calls of very short tools through its tables may be missing`, `file learning was unavailable; short-lived first loads of new provider files were not learned`, `a provider file was replaced or deleted before staging; it was not learned`, `file learning was disabled by the operator; short-lived first loads of new provider files were not learned`, `file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned`, `some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned`, `a learned loader note never joined a planned row; its file is listed unattached`, `a learned note key names more than one live file; the note is listed without file details`, `no live pin remains for a learned note key; the note is listed without file details`, `a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned`, `a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned`, `a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned`, `a provider file refused examination, so its exports could not be established; it was not learned`, `a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned`, `providers loaded only by short-lived processes are not attached in metrics mode (no file learning)`, `the owned startup step failed before the capture loop; the report holds what was captured up to the failure`, `the owned startup step failed before the capture loop; the trace holds what was captured up to the failure`, `the terminal identity recheck failed; provider sameness is unproven`, `the reaped child's tail could not be retired; its events may be missing or double-counted`, `the reaped child's tail drain was cancelled; its events are unproven`, `the reaped child's tail drain failed; its events are unproven`, `the terminal event drain failed; calls past the failure are unproven`, `the EVENTS reader could not be opened; calls are unproven`, `the terminal counter read failed; counts are unproven`, `the ring-loss line could not be emitted; loss is unproven`, `the terminal kernel evidence read failed; loss is unproven`, `the reaped child's tail drain reached its deadline; its events are unproven`, or the fail-closed `discovery unavailable`. The three run-tree reasons file under `run process tree`, never `discovery subject`, with the survivor count in `evidence.run_tree_handed_back`. The twenty-two learned reasons file under `learned provider file`, never `discovery subject`, with the counts in `evidence.learned_staged_files`, `evidence.learned_event_loss`, `evidence.learned_cap_skipped` and `evidence.learned_proof_gaps` (the table cap shares the file cap's counter; the row names which budget refused). The one metrics short-lived scope reason files under `metrics short-lived scope`, never `discovery subject`, with the count in `evidence.pid_descendant_gaps` (metrics lane only: profile and trace learn, and owned runs learn from their own tree, each with their own rows). The twelve handoff reasons file under their step or gap subject, never `discovery subject`. Arbitrary mapped paths, numeric PIDs, `/proc/<pid>` paths, cgroup paths, and raw error chains remain diagnostic-only. Every record still forces `PARTIAL`. |
| `surfaces` | Source, acquisition status, walk outcome, and function count for every surface. |
| `vendor_interfaces` | Present but undecoded interfaces. |
| `interface_list` | `C_GetInterfaceList` acquisition outcome. |
| `in_flight_at_end` | Entries with no matching return at shutdown. |
| `provider_changed` | A pinned provider object changed (ino, size or ctime) after attach; forces `PARTIAL`. |
| `authority` | How every probed object was authorized. `"hash-pinned"` is the only value this version emits: pinned by fd, hashed once with SHA-256, and re-checked by `fstat` `(ino, size, ctime)` during the capture. |
| `discovery[]` | One entry per discovered module — see below. |
| `discovery_conflicts` | Manifests whose recorded targets differ from the ones the scan decoded in the same object; the union is attached (spec §4.12). Forces `PARTIAL`. |
| `discovery_uncorroborated` | Modules whose offsets nothing corroborated: not mapped in scope, no scan, or a scan that decoded no table there — plus every stale manifest object safely replaced by the scan and every freshly pinned manifest module rejected by an exact target-object mismatch. Forces `PARTIAL`. |
| `discovery_uncorroborated_candidates` | Heuristic tables decoded but not admitted: past the per-object evidence-ordered cap (K=4) or past the remaining global budget. Informational — spilling lookalikes is correct admission, not a coverage gap — so it never forces `PARTIAL` on its own. Capture-lifetime high-water mark: a spill a later live merge resolves stays reported. |
| `manifest_object_fallbacks[]` | Stale optional-manifest objects ignored only after one exact scan-opened replacement table covered every dropped function claim. Each record is path/PID-free: `{manifest, object, reason, replacement}`, where `manifest` is an unsigned 32-bit ordinal, `object` is in `0..512`, `reason` is exactly `open_stale` or `identity_mismatch`, and `replacement` is the scan-owned `{dev, ino, sha256}` also present in `discovery[]`. A replacement identity is unique across the full array, including different manifest ordinals. At most 512 records. Each record contributes one to `discovery_uncorroborated` and forces `PARTIAL`. A missing, ambiguous, incomplete, or final-plan-absent replacement is fatal rather than published. |
| `module_ambiguous` | Attach slots two modules both publish: counted, never attributed. Forces `PARTIAL`. |
| `modules_skipped[]` | Modules the `MAX_SLOTS` attach ceiling cut short, `{name, reason}`, one record per module. A module new to the capture is refused whole — never attached in part, except a Detailed shared-scope Corroborated or Heuristic provider admitted on its most important endpoints when it does not fit whole (its `reason` reads `A of N endpoints attached; calls through the others are not counted (provider_partial)`) — and a refused module's `reason` opens with `module needs`. So is an attached module whose sources no longer list any endpoint it had and whose new listing does not fit; it still stays in `discovery[]`, which is capture history. A module already attached whose growth no longer fits keeps the endpoints it already had and stays in `discovery[]`: it is partially covered, not refused. Only its growth is omitted, and its `reason` opens with `admitted module needs`, stating the omitted count, the ceiling and the endpoints it kept. That record is the largest omission the capture saw for the module — a lower bound on the endpoints it omitted over the capture — and a later whole refusal supersedes it. Either kind forces `PARTIAL`; fatal only when a refusal leaves nothing to attach at all. `name` is the module path verbatim (the same target-namespace label caveat as `capture.modules[].path`); `reason` is the slot-count refusal (taken against the 2,112-slot release ceiling; older captures read 512). |
| `scan_unavailable` | `null`, or why the memory scan could not run (e.g. `"ptrace"`). Objects are still identified from `maps` + `.dynsym`, but no table is decoded, so any `--manifest` offsets stand alone. Forces `PARTIAL` in its own right: under `--cgroup` one unreadable process among readable ones still plans slots, so nothing else would notice. |
| `scan_ms` | Wall time the memory scan took, summed over the scanned processes. |

`table_entries` counts every exact target occurrence discovery decoded,
including the ones no probe can reach: a NULL table slot, and an entry whose
object could not be pinned. Both are counted here *and* listed in `skipped`, so
`slots` against `table_entries` reads as attached against seen. A `--manifest`
overlapping a scanned module does not add a second count for the same exact
target occurrence; distinct claims and true repeated occurrences remain
separate. `discovery[].tables[]` still shows one table record per source.

### `evidence.discovery[]`

| Field | Meaning |
| --- | --- |
| `dev`, `ino`, `sha256`, `path`, `build_id` | Identity of the module — same fields, and the same path caveat, as `capture.modules[]`. `sha256` is `null` when nothing pinned the object, never `""`: no digest was taken. |
| `objects[]` | Every object this module's **planned slots** attach into; a table entry may resolve into a dependency rather than into the module that published it, and an entry that never became a slot is in `skipped` instead. Each carries the same identity fields plus `identity_source` (`"mountinfo"` when the whole `{dev, ino}` was comparable against the mapping, `"stat"` when only the inode was, `"unpinned"` when this capture pinned nothing and compared nothing), `note`, and its own exact canonical `sources`. Object ownership is not inherited from the containing module. |
| `sources[]` | Exactly `["scan"]`, `["manifest"]`, or `["scan", "manifest"]`, in that canonical order. The same exact arrays apply independently to each `objects[].sources`. |
| `corroborated` | True exactly when at least one comparable `agreed` or `conflict` outcome was recorded for this final module. It is a summary only; consumers use the exact `corroboration[]` array for semantic decisions. |
| `corroboration[]` | Which §4.12 outcome each source pairing produced — one entry per `--manifest` that named this object, since `--manifest` is repeatable and one outcome must not hide another. Values: `single_source` (no manifest named it), `agreed`, `conflict` (both decoded targets and they differ), `scan_empty` (the scan pinned this object but decoded no table in it — the documented use of `--manifest`, counted as uncorroborated rather than as a disagreement), `uncorroborated` (not mapped in scope, or no scan), `identity_mismatch` (the manifest's freshly opened module object and the target's scan-opened module are different exact objects), and `object_fallback` (the module object itself was stale and `manifest_object_fallbacks[]` names the scan-owned replacement). |
| `tables[]` | `{version: [major, minor], entries, source, file_offset, linkage, exports_agreeing}` per function table published, one entry per source that saw it. `entries` counts usable targets only — NULL slots are excluded, never counted. `file_offset` is the table's version-word file offset (`null` for manifest tables, which record entry offsets rather than table locations, and where no file owner could be proven). `linkage` is the strongest publication evidence behind the table — `"interface"` (named by an interface triple), `"live_return"` (returned by a live provider export), `"manifest"` (operator-authoritative), `"exports"` (see below), or `"heuristic"` (bare decode with no linkage, whose slots are named `"unknown"` rather than carrying ordinal PKCS#11 labels). `"exports"` means the table was fully walked and every standard function name its own object defines in `.dynsym` (a definition, not an `STT_GNU_IFUNC` resolver) sits exactly at the target its ordinal holds, with at least one such agreement: two independent witnesses, the ABI position and the loader-facing symbol table, name the same function. A name the object does not export (stripped, IFUNC, or a NULL entry) is neutral; one exported anywhere else — including an entry forwarded into another object — refuses the whole table, which then stays `"heuristic"`. Where several standard names are defined at one target, that slot carries all of them and is `aliased`. Every linkage names slots; none gives a scan-found slot semantic authority, so `exports` changes labels only, never what is decoded. `exports_agreeing` counts the ordinals that agreed (`null` for manifest tables, which are not compared). |
| `interfaces` | How many interfaces were seen — **the most any one source saw, never the sum across sources**: the scan and a manifest describing one provider each count its interfaces, and each sees a subset (the scan records only an interface whose table it decoded), so this is a lower bound. **Never their names**: those are bytes read out of a provider's memory, and `p11scope inspect` is where they are shown. |
| `skipped[]` | The **table entries** this module published that no probe could attach to, `{name, reason}` — a subset of the top-level `skipped`, attributed to the module whose table carried them. It is deliberately not every loss involving this module: a loss recorded *about* the object as a whole — it could not be read, it was over the byte caps, its snapshot ended early, no table was decoded in it — has no entry to attribute, so it appears only in the top-level list as `discovery subject`. Read this list as "records this module published and lost", and the top-level list as the complete set; do not treat their difference as a category. |

Optional-input staleness is decided per object before planning. A locator that
no longer resolves is `open_stale`; an object that opens, remains stable through
its one hash, but disagrees with its recorded identity is `identity_mismatch`.
Neither status is enough to continue. The validated manifest object/provenance
relation must select exactly one scan-opened `PinnedObjectId`, and the decoded
tables of one exact scan module/view must cover every manifest function claim
removed for that object.
Only then is the object's manifest pin and every manifest-derived offset/slot/
target for it dropped and a `manifest_object_fallbacks[]` record published. A
stale module object drops its whole manifest table, because that table itself
belongs to the stale object. Fresh objects in a mixed manifest remain eligible.
Permission and arbitrary I/O failures, malformed input, an incomparable
identity, incomplete scan coverage, or a stale sole source remain fatal.

The `corroboration[]` value `identity_mismatch` is narrower: it describes a
freshly valid manifest module object that is not the exact object mapped in the
target. It is a source-pairing outcome, not the per-object stale-input result
recorded in `manifest_object_fallbacks[]`.

Kernel/event loss:

| Field | Meaning |
| --- | --- |
| `event_loss` | Ring-buffer reservations that failed. |
| `start_insert_failures` | Calls whose no-overwrite `START` insertion failed. |
| `unmatched_returns` | Returns with no removable `START` entry. |
| `rv_update_failures` | Failed `RV_COUNTS` updates. |
| `cgroup_scope_failures` | Native cgroup-membership helper failures. |
| `semantic_capture_failures` | Descriptor-selected argument or bounded user-memory reads that failed. |
| `unregistered_mechanisms` | Calls for mechanism ids that are readable but unapproved: not in the allowlisted capture policy, so never decoded. Counts every occurrence under `allowlisted`, including any lost later (unsafe diagnostic builds keep it at 0). v3 documents also list each such 32-bit id with its counts in `mechanisms[]` rows with `registered: false` (ids above `0xFFFFFFFF` count in the total only). Forces `PARTIAL`. |
| `template_tail_failures` | Internal second-template handoff failed; the first template may remain available, but the key-pair request is incomplete. |
| `malformed_records` | Event records rejected for ABI size mismatch. |

### Live discovery, pause, and the owned run

These fields are part of v2 — the identifier does not change, because v2 is
unpublished and no consumer has received a document without them. Every one of
them is present in `profile`, `metrics`, and the terminal `trace` `EVIDENCE`
object, with the single stated exception of `child_still_running`.

| Field | Type | Owner and meaning |
| --- | --- | --- |
| `attach_gap_ms` | integer or `null` | The longest known time that calls could pass uncounted before their hooks were in place: the maximum of the defined per-module earliest-causal-event-to-last-required-attach gaps, and of the times from a call that reported new functions of a provider to the last of their hooks. A time is left out while hooks wait for a free descriptor. `null` — never an invented `0` — when neither is known. A `0` therefore means measured and zero. |
| `pause` | `none` \| `sigstop` \| `partial` | Derived only from the three counters below, never labelled independently: `none` when `pause_attempts` is 0, `sigstop` when every attempt closed confirmed, `partial` when any attempt did not. A pause lifecycle error prevents a successful result rather than creating a fourth value. |
| `pause_attempts` | integer | Pause owners the coordinator opened, counted once each, plus any arming that failed before one could open. |
| `pause_confirmed` | integer | Owners that closed with the stop observed and the child resumed. |
| `pause_partial` | integer | Owners that closed without that confirmation. Forces `PARTIAL`. `pause_confirmed + pause_partial == pause_attempts` in every document. |
| `child_still_running` | boolean | **`run` only**: true only when capture ended while the owned child was still alive. Absent — not `null`, not `false` — from every `--pid`/`--cgroup` document, because a capture that owned no child cannot answer the question. |
| `discovery_ring_loss` | integer | BPF counter: `DISCOVERY` ring reservations that failed, across loader, exec, and export records. Never derived from received-record counts. |
| `discovery_state_failures` | integer | BPF counter: export entry-state no-overwrite/cleanup failures. |
| `discovery_read_failures` | integer | BPF counter: export table/interface bounded user-memory read failures **only**. Loader-state reads are deliberately excluded and are counted once, in `loader_discovery.state_read_failures`. |
| `discovery_truncated` | integer | One discovery-engine accumulator: source-declared record truncations, userspace decode failures, and every refused, invalid, or stale loader context, each fed exactly once. One exemption, and only one: a loader-hit rejection **fully explained by that view's already-queued exec refresh** — the same object at a new load base, and the refresh that rescans the view whole is already queued for that exact view — is counted by nothing, because nothing went unobserved. It publishes no skip either; only the causal timing proof is invalidated. Every other rejected context, including one whose process ended before its record could be resolved, is still counted. It is composed by summing four internal monotone accumulators rather than kept as a single stored field; the sum is exact and no source feeds it twice, and none of the four is published separately. |
| `loader_discovery` | object | The always-present finite live-loader aggregate. All-zero when nothing live ran; never absent, because an absent key would be a claim that nothing was measured. |
| `scheduling` | object | Always-present consumer-scheduling evidence: which bound broke when the event path lost data, and how the capture loop spent its time. Closed keys: `drain_repolls`, `drain_budget_exhaustions`, `capture_event_loss`, `detach_event_loss`, `capture_discovery_loss`, `detach_discovery_loss`, `terminal_drain_bound` (always 65536), `terminal_drain_truncated` (boolean), `sink_policy` (always `bounded-wait-drop`), `sink_stall_ms`, `sink_timeouts`, `sink_dropped_bytes`, `max_inter_drain_gap_ms`, `discovery_deferrals` (live discovery frames that spent their work budget and deferred the rest of their work, in order, to the next frame — a scheduling fact, never a loss; work still undone after the terminal drain is published as a loss instead), and `phase_ms` (`discovery`, `discovery_terminal`, `drain`, `maps`, `render`, `detach`, all unsigned 64-bit milliseconds). The loss splits are identities, not estimates: `capture_event_loss + detach_event_loss == event_loss` and `capture_discovery_loss + detach_discovery_loss == discovery_ring_loss` in every document. `terminal_drain_truncated` and any nonzero `sink_dropped_bytes` force `PARTIAL`. |

Every integer above is an unsigned 64-bit count, and no counter is a second
copy of another: each has exactly one owner — a BPF counter, the pause
coordinator's own aggregate, the causal-timing table, or the deduplicated
loader-context set — and a consumer must not add them together or derive one
from another.

#### `evidence.loader_discovery`

Seven keys in current v3 documents (six in v2: `benign_hits` is v3-only),
always all present, every leaf an unsigned 64-bit count. V3 documents
written before `benign_hits` existed omit it; readers treat the absence
as zero. Key order carries no meaning (a real document's object keys
arrive sorted).

| Field | Meaning |
| --- | --- |
| `strategies.debug_state_every_hit` | Exact bound contexts served by the `_dl_debug_state` hook on every hit. The only strategy that leaves no completeness gap. |
| `strategies.dlopen_return` | **Structurally zero in this build.** The key is always published, but this slice attaches `_dl_debug_state` only and has no `dlopen_return` product path at all, so nothing can increment it. Read a zero here as "this strategy does not exist yet", not as "it was available and unused". |
| `strategies.unavailable` | Contexts with no usable loader binding. Forces `PARTIAL`. |
| `dlopen_timing.*` | One classification for each exact bound context whose load kind is an ordinary `dlopen`: `qualified_pre_constructor`, `known_pre_relocation`, `unproven`, `none`, `pause_protected`. `qualified_pre_constructor` and `pause_protected` are not gaps. `pause_protected` (v3 documents only): an owned `run` whose confirmed pause held every loader hit of the context and every table it published until that table's probes were attached, so no call through the table ran unobserved. Any hit, deferred scan or attach that happened while the child ran, and any unconfirmed cycle, leaves the context `unproven`. |
| `initial_set_timing.*` | The same five classifications for the owned run's pre-exec initial-set context. |
| `initial_set_capture.eligible` / `.none` / `.pause_protected` | Whether an owned `run` could capture its child's initial provider set before the child's first constructor ran (`eligible`), could not (`none`, forces `PARTIAL`), or had it held by its pause as above (`pause_protected`, not a gap). |
| `hits` | Scoped BPF debug-state hit counter, incremented before ring reservation and never derived from received-record counts. A hit is not a loss: this counter alone never changes the verdict. |
| `benign_hits` (v3 only) | Loader hits whose records resolved benignly: accepted, scan complete, no new provider module, no suspicious close — or pause-protected (the pause, not the scan, is the proof). Never above `hits`; the checker refuses the document when it is. Absent in v2 documents, where it reads as zero. |
| `state_read_failures` | The separate BPF counter for `_r_debug.r_state` reads. There is no second public copy of it, in this object or beside it. |

With the empty compiled-in timing catalog this build ships, only `unproven`,
`none` and `pause_protected` are reachable in either timing group, and
`initial_set_capture.eligible` is unreachable. A dlopen timing class is a gap
only while a hit is unaccounted: an armed loader that never fired cannot have
missed a late provider's first call, and (v3) a hit whose record resolved
benignly loaded nothing the capture could have missed calls through — a failed
or refcount `dlopen`, a close that removed only retained code, or any load
under pause proof. What stays a gap is a hit with no benign resolution: a new
provider (a true late window), a close nobody's mapping explains (a transient
open-close cycle), an incomplete or skipped scan, or a lost or rejected record.
Pause-protected timing exonerates independently of the hit accounting, as
before.

The three classification groups are one partition of the same exact bound
context set, not three independent tallies:

- `strategies` totals the same number of contexts as `dlopen_timing` and
  `initial_set_timing` together;
- `initial_set_capture` totals the same number as `initial_set_timing`;
- there is at most one initial-set context in any document — a `run` owns one
  child, and a `--pid`/`--cgroup` capture arms none.

Repeated arming of one context updates its classification instead of adding a
second, so these are per-context counts and never per-record counts. Nothing in
this object identifies a context: no loader path, digest or build ID, address,
pointer, cookie, context id, delta, proof id, absent-state sentinel, signal
record, interface name, marker, or process identity is published beside the
counts (`docs/privacy/allowlist-v1.md`).

#### The unprotected live window

Current captures preserve two static probe transition categories under the
`discovery subject` skip name. `static probe coverage gap incomplete` means
an actual detach occurred and the final exact pairs or comparable clock remain
incomplete. It can also describe recovered pairs whose interval is still
clock-unknown. `static probes detached and exact pairs reattached` means all
affected final pairs completed with known comparable clocks; the earlier
coverage gap remains in capture history. Neither category assigns a missing
call count, names an individual provider or supplies a per-call interval.
Both are observation loss through `skipped`; recovery cannot erase the loss.
They do not change the loader-window inference below or make an unknown
`attach_gap_ms` defined.

The completeness verdict consumes one more live-discovery fact: whether any
module's first required attach key was learned from a live loader or export
event that no confirmed pause owner protected. The v3 documents publish it as
`unprotected_live_windows` (0 or 1) and name it among
`gap_classes.observation.causes`; v2 did not publish it. It was held back
because the value is an inference, never for privacy: both of its inputs are
already public.

It is worth stating plainly how the value is obtained: the implementation
treats a capture as having had an unprotected live window when a loader hit
is unaccounted — `loader_discovery.hits` above `benign_hits` (v2: `hits > 0`,
which reads `benign_hits` as zero) — and `pause` is not `sigstop`: "an
unresolved live window happened at all, and no confirmed pause owner protected
it". That is a capture-level approximation of a per-module condition, and it
is inexact in one remaining direction: under-inclusive, because the
export-event lane can establish a first required key without incrementing
`hits`. The old over-inclusion — a benign load forcing `PARTIAL` — is gone:
hits whose records resolve benignly no longer count as windows. It can only
ever downgrade a verdict, never raise one, and it is expected to be replaced
by a measured value.

Process and semantic uncertainty:

| Field | Meaning |
| --- | --- |
| `process_tracking_fallbacks` | pidfds demoted or unavailable but safely replaced by `/proc/<pid>/stat` start-time tracking. Informational. |
| `process_tracking_failures` | Neither pidfd nor start-time identity could be established. |
| `process_tracking_evictions` | Process identity records evicted at the bounded capacity. |
| `state_reconciliations` | Local state contradicted by a conclusive provider return and was corrected. |
| `session_cancel_ambiguities` | Multi-operation cancellation results could not be attributed exactly. |
| `session_cancel_unknown_flags` | `C_SessionCancel` contained unknown flag bits. |
| `operation_state_imports` | Successful `C_SetOperationState`; imported hidden state cannot be reconstructed. |
| `auth_state_ambiguities` | Login/logout/PIN-lock transitions invalidated uncertain local operation state. |
| `async_target_failures` | Async target name/value could not be safely correlated. |
| `async_orphans` | Complete/get-id/join observed without its pending record. |
| `async_duplicates` | A pending/detached async key was reused. |
| `async_evictions` | Async state evicted at its bounded capacity. |
| `fork_state_ambiguities` | A child used state that was not proven fork-safe. |
| `semantic_state_drops` | New semantic keys refused after the bounded per-capture state budget was exhausted. Aggregate kernel counts remain authoritative. |
| `mechanism_id_overflow` | v3 only: mechanism observations shed because the per-id table already held 256 distinct ids, one count per shed observation. Forces `PARTIAL`. Absent from historical v2 documents. |
| `semantic_history_drops` | Closed or unauthenticated history records omitted from semantic totals: a rejected admission is counted here and gates `completeness`, never dropped silently. Forces `PARTIAL`. |
| `pending_at_end` | Pending or detached async records remaining at shutdown. |
| `orphan_ops` | Operational calls without a captured active init. Informational because attach may start mid-operation. |
| `unmatched_closes` | Successful close with no captured open. Informational for the same reason. |
| `shape_decode_failures` | Calls for known allowlisted shapes that did not decode. Informational when other calls for the id decoded. |
| `shape_decode_total_failures` | Mechanism ids whose allowlisted shape never decoded in this capture. |
| `templates_truncated` | At least one template exceeded `MAX_ATTRS` or became unreadable mid-walk. |
| `completeness` | `COMPLETE` or `PARTIAL`. |

`COMPLETE` requires all discovery surfaces to be acquired and fully walked,
no undecoded vendor interface or failed interface-list acquisition, every
planned probe attached, and zero ambiguity/loss fields. It additionally requires
that discovery found something and planned something: **an empty `discovery[]`,
or `slots: 0`, is always `PARTIAL`**. A capture that observed nothing has no
attach failure and no skip to report, so gap counters alone would call it
complete — the most misleading verdict this tool could publish. `slots: 0` is
not a rare case: a scan refused `/proc/<pid>/mem` still names every mapped
object, with no tables, so any ptrace-refused capture lands there. The only nonzero
fields permitted in a complete document are the explicitly informational
`process_tracking_fallbacks`, `orphan_ops`, `unmatched_closes`, and
`shape_decode_failures`. An alternate or null interface name can be walked as
a structurally corroborated known prefix, but that surface deliberately keeps
the verdict `PARTIAL`.

Live discovery adds its own gates, and `COMPLETE` additionally requires all of
them:

- `discovery_ring_loss`, `discovery_state_failures`, `discovery_read_failures`,
  and `discovery_truncated` are all zero;
- `pause_partial` is zero (a partially confirmed pause owner is a gap; an
  unattempted pause, `pause: none`, is not);
- in `loader_discovery`: `strategies.dlopen_return` and `strategies.unavailable`
  are zero, every timing classification other than `qualified_pre_constructor`
  and `pause_protected` is zero in **both** timing groups (the dlopen group
  only while a hit is unaccounted: v3 `benign_hits < hits`, v2 `hits > 0`),
  `initial_set_capture.none` is zero, and `state_read_failures` is zero.
  `hits`, `benign_hits`, `initial_set_capture.eligible` and `.pause_protected`
  are not gaps;
- no `functions[]` row is `module_unresolved`;
- the unpublished unprotected-live-window input above is zero.

Each of those is sticky for the rest of the capture, because the counter behind
it is never decreased anywhere in the pipeline: a later clean tick cannot
subtract a loss that already happened, so a verdict that has gone `PARTIAL`
stays `PARTIAL`. (`hits` and `attach_gap_ms` never gate the verdict: a measured
gap is a measurement, not a loss.)

**A written profile is always `PARTIAL`.** Detaching a perf link stops new
probe invocations but does not wait for BPF callbacks already executing on
another CPU, so no terminal snapshot can prove it drained everything. The
in-capture verdict above still governs live rendering, and the final document
is downgraded once on the way out. Read a clean run as `PARTIAL` with every
concrete gap counter zero — that combination, not the `COMPLETE` string, is
what the release lanes assert
(`scripts/check-capture-evidence.py: terminal_capture_is_clean`).

`trace` ends its `-o` report with `EVIDENCE {json}` (and stdout under `-v`
or `-o -`; plain default stdout ends with the human tail instead). The JSON
object is this same evidence contract, including its final `completeness`
verdict; `LOST n events` remains an immediate human-readable notification
when ring loss grows.

## `functions[]`

One item per attach slot:

| Field | Meaning |
| --- | --- |
| `names` | Every standard function name resolving to the target — or exactly `["unknown"]` when no authorized source named it (an unlinked heuristic table's ordinal labels are never presented as PKCS#11 names). `["unknown"]` is not a key: several rows can carry it. |
| `aliased` | Whether more than one name shares the target. |
| `target` | `{object, file_offset}`: the exact function this row counts. `object` is the pinned `{dev, ino, sha256}` the probe attaches into, identified exactly as `discovery[].objects[]` identifies it (a forwarded entry names the dependency, not the module); `null` only when no pin identity was recorded for it. `file_offset` is the function's offset inside that file, so `nm -D` or a disassembler over the same hash-identified file resolves an unnamed row offline. Each row is a distinct aggregate cell: one target has one row, except that a target retired and attached again during the capture gets a fresh cell and so a second row. |
| `ordinals` | Sorted, unique `{table_file_offset, ordinal}` objects: every function-list position that reached `target`. `ordinal` is the position in the standard list (the 104-name catalog every walkable layout is a prefix of); `table_file_offset` is the reaching table's `discovery[].tables[].file_offset`, or `null` for a manifest surface, a selection table, or a table with no provable file owner. A position is never presented as a name. Two or more distinct `ordinal`s disclose that several functions share one target — the grouping an `["unknown"]` row would otherwise hide. Empty for a target no table position reached (for example the provisional `C_GetFunctionList` export). |
| `module` | `{dev, ino, sha256}` of the module these counts belong to, matching one `capture.modules[]` entry (its `sha256` may be `null` on the same terms); `null` when the owner is not knowable — see the exclusive relation below. |
| `module_ambiguous` | True exactly when `module` is `null` because two modules claim the slot. The counts are real; the owner is not knowable and is never guessed. |
| `module_unresolved` | True exactly when `module` is `null` because this allocated aggregate cell has **no accepted sole owner at all**. Forces `PARTIAL`. |
| `calls` | Returns observed by the aggregate map. |
| `errors` | Nonzero returns excluding `CKR_PENDING`. |
| `pending_returns` | Returns equal to `CKR_PENDING`; also present in `rv_counts`. |
| `in_flight` | Entries minus returns at read time. |
| `latency_ns` | Timing availability: a histogram object, a timestamps object with measured `total`/`max` and unavailable percentiles, or `null` when timing was not measured. See below. |
| `rv_counts` | Full-width `CK_RV` formatted as a 16-digit hex key to count. |

Aliased slots are never split into guessed per-name counts.

### Timing availability

The native counter cell's measurement capability determines `latency_ns`,
independently of semantic authorization and the numeric values:

| Capability | `latency_ns` |
| --- | --- |
| Counts | `null`: timing was not measured. |
| Timestamps | Object with `approximate: false`, null `p50`/`p95`/`p99`, and measured `total`/`max`. No histogram was recorded. |
| Latency, including legacy reports | Object with `approximate: true`, bucket-lower-bound `p50`/`p95`/`p99`, and measured `total`/`max`. Percentiles are null when the histogram has no observations. |

A measured zero remains zero; it is never used to infer unavailable timing.
`approximate` describes the percentiles. It does not assert a loss-free
capture: totals and maxima retain their source's accounting and loss limits,
and capture evidence still determines completeness. Timing availability does
not change the aggregate authority for `functions[]` or add semantic detail
counts into those totals.

Current v3 documents can additionally describe the accepted counter read and
its availability in optional `evidence.counter_collection` metadata, documented
in [the v3 schema](observed-profile-v3.md). Historical v2 documents retain
their existing evidence shape. Timing capability alone does not prove that a
read was fresh or that a capture was complete.

### The owner relation is exact and exclusive

`module`, `module_ambiguous`, and `module_unresolved` are one relation with
exactly three legal shapes, and a consumer may switch on them directly:

| `module` | `module_ambiguous` | `module_unresolved` | Meaning |
| --- | --- | --- | --- |
| object | `false` | `false` | One accepted sole owner. |
| `null` | `true` | `false` | Two modules publish this target: counted, never attributed. |
| `null` | `false` | `true` | An allocated aggregate cell with no accepted sole owner. |

`null, false, false` is not a legal row: an unattributed count always states
which of the two reasons applies. Both flags true is likewise illegal —
**an unresolved owner is not two-module ambiguity and is never relabelled as
it**. Ambiguity means two candidates and no way to choose; unresolved means no
accepted candidate at all, which is why they gate different things:
`evidence.module_ambiguous` counts the ambiguous slots, while an unresolved
owner has no public counter and appears only as this per-row boolean.

`module_unresolved` is one finite boolean and carries nothing else. There is no
reason string, no process identity, no path, no cookie, and no internal owner
key beside it — the fact that the cell is unowned is the whole published
statement, and it forces `PARTIAL` so the count is never read as attributed.

## `mechanisms[]`

| Field | Meaning |
| --- | --- |
| `mechanism`, `mechanism_hex` | 64-bit mechanism id. Registered ids are admitted by the capture policy (finite published registry membership); v3 documents additionally list unregistered ids as bare numbers with counts (see `registered`). Historical v2 documents list registered ids only. |
| `name` | v3 only: the `CKM_*` name when the id is a known standard or listed vendor mechanism, else null, never guessed. Display only: naming never affects counts, publication or row presence. Absent from historical v2 documents. |
| `registered` | v3 only: `true` when the BPF return path found the id in `MECH_SHAPE`, `false` for an unregistered publication (numeric id plus call/error counts only, never decoded; a listed vendor id additionally carries its display-only name). Absent from historical v2 documents. |
| `ops` | Operation categories observed for this id. |
| `calls`, `errors` | Event-derived semantic calls and non-success final results. |
| `latency_ns` | Always the histogram object shape, independent of function timing availability; async semantic latency spans pending entry to completion. |
| `params` | Always `null` under the default `allowlisted` policy. A separately enabled unsafe diagnostic capture may contain distinct decoded parameter combinations with counts. |
| `params_omitted` | v3 only, present exactly when `params` is `null`: `policy` (the `allowlisted` policy disables parameter decoding), `no_shape` (no diagnostic shape is published for this id; decoding was not attempted) or `decode_failed` (a shape exists but every decode attempt failed). A `null` never means "no parameters were passed". |
| `note` | Whether decoding was unavailable, failed totally, or succeeded. |

The following parameter objects describe the unsafe diagnostic representation;
they are not emitted by the default release policy:

```json
{"shape":"rsa_pkcs_pss","hash_alg":592,"hash_alg_hex":"0x250","mgf":2,"salt_len":32,"count":1}
{"shape":"gcm","layout":"v2.20","iv_len":12,"aad_len":8,"tag_bits":128,"count":1}
{"shape":"gcm","layout":"v2.40","iv_len":12,"aad_len":8,"tag_bits":128,"count":1}
```

No arbitrary parameter bytes are serialized.

## `sessions`

| Field | Meaning |
| --- | --- |
| `opened` | Explicit successful opens observed. |
| `inherited` | Fork-safe sessions copied into a child process. |
| `closed` | Tracked sessions retired for any conclusive reason: successful close/close-all/finalize, whole-process exit, or PID-generation replacement. |
| `async_opened` | Successful opens requested with `CKF_ASYNC_SESSION`. |
| `peak_concurrent` | Maximum tracked sessions across process identities. |
| `balance` | Saturating `opened + inherited - closed`. |

`sessions.closed` is a lifecycle-retirement count, not a count of
`C_CloseSession` calls. Use `functions[]` for API call counts.

## `logins`

Object from numeric `CK_USER_TYPE` strings to successful-login counts. No PIN,
username, or raw session handle is present.

## `templates`

`templates.operations[]` contains `names`, `aliased`, an optional template
`role` (`public`/`private` where applicable), `requested: true`, numeric
`attr_types`, tri-state allowlisted `policy_booleans`, and `truncated`.
These are application requests, never assertions about effective object
policy. Attribute values other than the 11 one-byte policy booleans are not
captured.

## `cgroups[]`

Each item has numeric `cgroup_id`, best-effort `label`, calls, errors, and a
per-mechanism breakdown. A missing label is `null`; the resolver never guesses.
Each per-mechanism row carries the numeric id (`mechanism`,
`mechanism_hex`), calls and errors; v3 documents additionally carry
`name` and `registered` with the same meaning as the `mechanisms[]`
fields (absent from historical v2 documents).

## v1.4 → v2 migration

Breaking:

- `capture.module` (one object) → `capture.modules[]` (one entry per discovered
  module, each `{path, dev, ino, sha256, build_id}`). A capture can now
  legitimately observe more than one provider in one process (a p11-kit proxy
  and its backend), so a single field could not stay honest.
- `functions[]` items gain `module: {dev, ino, sha256}`; a slot claimed by two
  modules renders `module: null, module_ambiguous: true` and is counted, never
  attributed. The flag is spelled `module_ambiguous` rather than `ambiguous`:
  the item already carries `aliased` for *name* ambiguity, and this spelling
  matches the `evidence.module_ambiguous` counter that totals these slots.
- `evidence.surfaces[].source` no longer contains an interface's recorded name.
  An interface surface is labelled `interface[<index>] <classification>`
  (`exact_standard` or `corroborated_standard_prefix`). The name is
  provider-supplied bytes and belongs to `p11scope inspect`, not to a capture
  document (spec §4.3, [`docs/privacy/allowlist-v1.md`](../privacy/allowlist-v1.md)).
- Both identifiers change, including the metrics one, whose evidence object
  carries all of the above: `v1.1-metrics` → `v2-metrics`.

Added:

- `evidence.authority` — `"hash-pinned"`: the provider was pinned by fd, hashed
  once with SHA-256, and re-checked by `fstat` `(ino, size, ctime)` during the
  capture.
- `evidence.discovery[]` — per module: identity, the objects its entries live
  in, whether it came from the memory `scan` or a `--manifest`, whether a
  manifest was corroborated by the scan and how, its tables and interface count,
  and anything skipped.
- `evidence.discovery_conflicts`, `evidence.discovery_uncorroborated`,
  `evidence.manifest_object_fallbacks[]`, `evidence.module_ambiguous`, `evidence.modules_skipped[]`,
  `evidence.scan_unavailable`, `evidence.scan_ms`.
- Each of those, and an empty `discovery[]` or `slots: 0`, forces `PARTIAL`.
- `evidence.skipped` additionally carries object-level losses (a provider
  discovery could not read at all), which v1.4 only printed to stderr.

Added by Slice 1b-2, in the same v2 and under the same identifier — v2 is
unpublished, so no consumer ever received a document without them, and a second
identifier would only invent a migration nobody has to make:

- `evidence.attach_gap_ms`, `evidence.pause`, `evidence.pause_attempts`,
  `evidence.pause_confirmed`, `evidence.pause_partial`, the four live-discovery
  loss counters (`discovery_ring_loss`, `discovery_state_failures`,
  `discovery_read_failures`, `discovery_truncated`), and the always-present
  `evidence.loader_discovery` aggregate — see "Live discovery, pause, and the
  owned run" above for the exact types, owners, and gates;
- `evidence.child_still_running`, present only in a document `run` produced;
- `functions[].module_unresolved`, completing the exact owner relation.

`child_still_running` is the one field that is **absent rather than null** when
it does not apply: a capture that owned no child cannot answer the question, and
an always-present field would be a claim that it was measured. Every other field
above is always present, all-zero (or `null`, for the deliberately nullable
`attach_gap_ms`) when nothing live ran.

## v0-metrics → v1.1-metrics migration

`p11scope/observed-profile/v1.1-metrics` replaces the experimental
`v0-metrics`. This is intentionally a major schema change: `capture.module`
is now `{path, build_id}`, function return codes are full-width, and the
expanded evidence object carries independent loss classes. It additionally
carries `capture.privacy_mode`, always `aggregate-only`: metrics mode reads no
call arguments in the kernel at all, so it cannot contain argument-derived
metadata regardless of build features.

## v1.2 → v1.4 migration

Everything in the v1.2 → v1.3 section below applies, plus the safe-policy
revision:

- `capture.privacy_mode` names the kernel capture policy that produced the
  document (`allowlisted` by default, `unsafe-unvalidated-metadata` only in a
  build that opted into the feature *and* passed the flag).
- Under `allowlisted`, pointer-derived function metadata appears only when it
  matched the 104-name function catalog exactly. A caller that aliases a
  function-metadata pointer elsewhere yields no decoded value rather than an
  arbitrary read. Mechanism ids are public constants and publish as numeric
  id plus call/error counts (v3 documents list unregistered ids as bare
  numbers with `registered: false`; historical v2 documents list registered
  ids only) — see the allowlist-v3 unregistered-id row.
- Mechanism parameter and template decoding beyond that finite equality is
  absent from the default eBPF object. Every emitted mechanism therefore has
  `params: null`, and `templates.operations` is always empty under `allowlisted`,
  regardless of the mechanism's diagnostic shape. The policy notes distinguish
  disabled capture from an observation that no parameters/templates were used.

### v1.2 → v1.3 (folded into the above; v1.3 was never published)

This is a semantic, not merely additive, revision:

- `capture.module` is the shared `{path, build_id}` object.
- `functions[].pending_returns` distinguishes `CKR_PENDING`, and pending is
  excluded from `functions[].errors`.
- process, START/RV/cgroup, state-reconciliation, fork, cancellation, and PKCS
  #11 3.2 async evidence fields were added.
- `sessions` gained `inherited` and `async_opened`.
- `sessions.closed` now counts every conclusively retired tracked session,
  including close-all, finalize, process exit, and PID reuse. In v1.2 it meant
  only a successful `C_CloseSession` matched to a captured open. Consumers that
  estimate explicit-close rates must use `functions[]` instead.
- `sessions.balance` is now `opened + inherited - closed`.

Earlier v1/v1.1/v1.2/v1.4 documents remain distinguishable by their schema
strings; consumers must not reinterpret them as v2. The historical sections
above describe those documents as they were published — `capture.module` in them
means the singular object v2 replaced.

## Privacy boundary

No PIN, key material, raw session handle, arbitrary buffer, label/id value,
signature, plaintext/ciphertext, IV/AAD bytes, or unrestricted mechanism/
attribute parameter bytes appear in either schema. See
[`docs/privacy/allowlist-v1.md`](../privacy/allowlist-v1.md).
