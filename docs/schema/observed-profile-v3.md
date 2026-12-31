<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# `observed-profile.json` schema v3

The version in `p11scope/observed-profile/v3` identifies this file format.
The file describes activity during a capture. It does not declare or verify
a provider or consumer profile from [PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html).

Current exact schema identifiers:

- profile: `p11scope/observed-profile/v3`
- metrics: `p11scope/observed-profile/v3-metrics`

Schema identifiers are opaque exact dispatch keys: a consumer must dispatch on
the exact string.

Both documents carry `capture.privacy_mode`, naming the policy that produced
them: `allowlisted` (the profile/trace default), `aggregate-only` (the only
metrics policy, which reads no call arguments at all), or
`unsafe-unvalidated-metadata`. The policy is fixed in the eBPF object before
attachment and its maps are frozen, so the label describes kernel behavior
rather than a userspace intention.

A capture no longer needs a manifest at all: it discovers providers by reading
the target's own mapped memory. `p11scope-manifest/6` remains a separate,
**optional** discovery *input* schema produced by the offline helper
`p11scope-discover`, for a provider whose table the scan cannot read. It keeps a
GNU build-ID when present and the whole-file SHA-256 that the observer matches
against the pinned object at attach; the schema also carries the
`provenance_objects` closure, which the observer reads only for the
`{device, inode}` an object had when it was recorded, never for authorization.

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
for semantic joins. A public fallback record cannot distinguish a module
fallback from a dependency fallback, so it never restores semantic eligibility.

Count-only is a reduction in provider-memory reads and adds no allowlisted
field. Metrics therefore exposes aggregate calls, return values, and latency,
not descriptor-selected semantic state.

## Top-level objects

Profile mode always emits:

```json
{
  "schema": "p11scope/observed-profile/v3",
  "lane": "profile",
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
| `skipped` | Everything discovery could not use, at every granularity it works at. **Entries**: a NULL table slot, an entry whose object could not be pinned, an unresolvable manifest record. **Objects**: a mapping with no usable pathname, exports that could not be read, an object over the byte caps, an incomplete snapshot, or a provider with no decoded file-backed table. **Processes and scope**: a process or cgroup subtree that could not be scanned, and the `MAX_SCAN_PIDS` cap. Such a skip may be the only record of a provider that was never decoded. Identical internal losses are deduplicated before rendering; two different losses remain two records even if sanitization gives them the same public pair. The public `{name, reason}` is finite: `name` is an exact standard function, the gated `unknown` of a null slot in an unlinked table, or `discovery subject`, or (a stop while the programs were loaded only) `capture start`, or (run-tree scope gaps only) `run process tree`, or (learned-file gaps only) `learned provider file`, or (metrics short-lived scope gaps only) `metrics short-lived scope`, or (owned-handoff gaps only) the failed step (`pause arm`, `exec handoff`, `post-release pause revalidation`) and the six gap subjects (`provider identity`, `original root tail`, `events drain`, `counter collection`, `ring loss report`, `kernel evidence`); `reason` is exactly `null pointer`, `function entry unavailable`, `function table unavailable in file-backed data`, `provider files with the same bytes could not be compared by the kernel; a call may be counted at more than one of them, or be missing`, `a provider file was found to be the same file as another one only after both were in use; totals can count its calls twice`, `the kernel could not say whether this is the file that is watched under the same number already; that one stays, and if they are two, calls through this one are missing until that is known`, `another file is watched under the same number already; that one stays, and calls through this one are not counted`, `a library and its changed copy are watched under the same number already; calls through a third file are not counted`, `two different files with the same bytes have one number; which one a program uses is not known`, `a library file is open for writing; calls into it are not counted until it is closed`, `a library file is changing; it is hooked again once it is read`, `physical identity is ambiguous; the collision group was not attached`, `static probe coverage gap incomplete`, `static probes detached and exact pairs reattached`, `capture process-view capacity was exhausted; remaining generations were not scanned`, `discovery deep-scan selection was capped; unselected processes may contain undiscovered providers`, `loader context capacity 256 is exhausted`, `loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused`, `a deferred loader memory scan exceeded the bounded loader-context ledger`, `the bounded loader-arm catch-up ledger was full`, `capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval`, `tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick`, `tick admission window exhausted; pending new processes were deferred to the next tick`, `manifest object unavailable`, `prearm object unavailable`, `discovery transport unavailable`, `process exited mid-flight`, `process exited during its memory re-scan`, `exit not proven at capture end`, `scan budget exhausted`, `no unique attached loader context`, `a program changed its mappings each time p11scope read it, so a library was not looked at in that program; its calls may be missing`, `the hook that finds libraries opened later could not be set`, `process-tree members were still present when the command exited; their calls after the run end are out of scope`, `only the started command is observed`, `handed-back descendants are unknown`, `a provider file was learned after its first use; its earlier calls were not observed`, `file-learning events were lost; some provider files may not have been learned`, `file learning reached its 32-file per-capture cap; further provider files were not learned`, `table learning reached its 32-module per-capture cap; further provider tables were not learned`, `a learned provider's tables lost their pinned identity; its calls were not observed`, `the function table of a learned provider file was read late or not at all; calls through it to functions that are not exported may be missing before that`, `no program was seen receiving the function table of a learned provider file; calls through another table than the ones in the file may be missing`, `the search for function tables in a learned provider file used up its allowance before the end of the file; calls through a table it did not reach may be missing`, `a learned provider file has more relocations or function tables than p11scope reads from a file; calls of very short tools through its tables may be missing`, `a learned provider file became shorter or unreadable while p11scope searched it for function tables; calls through a table it did not reach may be missing`, `file learning was unavailable; short-lived first loads of new provider files were not learned`, `a provider file was replaced or deleted before staging; it was not learned`, `the kernel did not say which file a learned provider in a container is; it got no hooks, so its calls are missing`, `file learning was disabled by the operator; short-lived first loads of new provider files were not learned`, `file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned`, `some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned`, `a learned loader note never joined a planned row; its file is listed unattached`, `a learned note key names more than one live file; the note is listed without file details`, `no live pin remains for a learned note key; the note is listed without file details`, `a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned`, `a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned`, `a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned`, `a provider file refused examination, so its exports could not be established; it was not learned`, `a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned`, `providers loaded only by short-lived processes are not attached in metrics mode (no file learning)`, `the owned startup step failed before the capture loop; the report holds what was captured up to the failure`, `the owned startup step failed before the capture loop; the trace holds what was captured up to the failure`, `the terminal identity recheck failed; provider sameness is unproven`, `the reaped child's tail could not be retired; its events may be missing or double-counted`, `the reaped child's tail drain was cancelled; its events are unproven`, `the reaped child's tail drain failed; its events are unproven`, `the terminal event drain failed; calls past the failure are unproven`, `the EVENTS reader could not be opened; calls are unproven`, `the terminal counter read failed; counts are unproven`, `the ring-loss line could not be emitted; loss is unproven`, `the terminal kernel evidence read failed; loss is unproven`, `the reaped child's tail drain reached its deadline; its events are unproven`, or the fail-closed `discovery unavailable`. A capture can also file the rows about programs without a hook on the loader, each under its own name: `a program ended; a library that it loaded after p11scope's last look is not listed` (`programs that ended, libraries loaded last may be missing`), `a program loaded a library after p11scope's last look; it is not listed` (`libraries loaded after the last look`) and `p11scope could not check what a running program loaded after its last look` (`libraries not checked after the last look`). Only these rows carry a third field, `programs`: how many programs the row speaks of. The reason in JSON is the fixed text above; the text reports say the number inside it. A capture stopped while its programs were loaded files one row, `capture start` with `stopped before the probes were attached; no call was counted`: nothing was attached, so no call was counted. The three run-tree reasons file under `run process tree`, never `discovery subject`, with the survivor count in `evidence.run_tree_handed_back`. The twenty-four learned reasons file under `learned provider file`, never `discovery subject`, with the counts in `evidence.learned_staged_files`, `evidence.learned_event_loss`, `evidence.learned_cap_skipped` and `evidence.learned_proof_gaps` (the table cap shares the file cap's counter; the row names which budget refused). The one metrics short-lived scope reason files under `metrics short-lived scope`, never `discovery subject`, with the count in `evidence.pid_descendant_gaps` (metrics lane only: profile and trace learn, and owned runs learn from their own tree, each with their own rows). The twelve handoff reasons file under their step or gap subject, never `discovery subject`. Arbitrary mapped paths, numeric PIDs, `/proc/<pid>` paths, cgroup paths, and raw error chains remain diagnostic-only. Every record still forces `PARTIAL`. |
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
| `modules_skipped[]` | Modules the `MAX_SLOTS` attach ceiling cut short, `{name, reason}`, one record per module. A module new to the capture is refused whole — never attached in part, except a Detailed shared-scope Corroborated or Heuristic provider admitted on its most important endpoints when it does not fit whole (its `reason` reads `A of N endpoints attached; calls through the others are not counted (provider_partial)`) — and a refused module's `reason` opens with `module needs`. So is an attached module whose sources no longer list any endpoint it had and whose new listing does not fit; it still stays in `discovery[]`, which is capture history. A module already attached whose growth no longer fits keeps the endpoints it already had and stays in `discovery[]`: it is partially covered, not refused. Only its growth is omitted, and its `reason` opens with `admitted module needs`, stating the omitted count, the ceiling and the endpoints it kept. That record is the largest omission the capture saw for the module — a lower bound on the endpoints it omitted over the capture — and a later whole refusal supersedes it. Either kind forces `PARTIAL`; fatal only when a refusal leaves nothing to attach at all. `name` is the module path verbatim (the same target-namespace label caveat as `capture.modules[].path`); `reason` is the slot-count refusal (taken against the 2,112-slot release ceiling). |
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
| `corroboration[]` | Which §4.12 outcome each source pairing produced — one entry per `--manifest` that named this object, since `--manifest` is repeatable and one outcome must not hide another. Values: `single_source` (no manifest named it), `agreed`, `conflict` (the names and places differ: for a manifest from symbols, a surface whose source is `symbols` and which lists places without claiming a table, a place that is neither in a table the scan read nor exported by the file under that name; or a manifest with a place that the file refuses), `scan_empty` (the scan pinned this object but decoded no table in it — the documented use of `--manifest`, counted as uncorroborated rather than as a disagreement), `uncorroborated` (not mapped in scope, or no scan, or the scan saw none of the places of a manifest from symbols or from getters, so nothing confirms it), `identity_mismatch` (the manifest's freshly opened module object and the target's scan-opened module are different exact objects), and `object_fallback` (the module object itself was stale and `manifest_object_fallbacks[]` names the scan-owned replacement). |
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
| `semantic_capture_failures` | Descriptor-selected argument or bounded user-memory reads that failed, and calls through a hook that the report's reader did not know yet. |
| `unregistered_mechanisms` | Calls for mechanism ids that are readable but unapproved: not in the allowlisted capture policy, so never decoded. Counts every occurrence under `allowlisted`, including any lost later (unsafe diagnostic builds keep it at 0). Documents also list each such 32-bit id with its counts in `mechanisms[]` rows with `registered: false` (ids above `0xFFFFFFFF` count in the total only). Forces `PARTIAL`. |
| `template_tail_failures` | Internal second-template handoff failed; the first template may remain available, but the key-pair request is incomplete. |
| `malformed_records` | Event records rejected for ABI size mismatch. |

### Live discovery, pause, and the owned run

Every one of these fields is present in `profile`, `metrics`, and the terminal `trace` `EVIDENCE`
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

Seven keys, always all present, every leaf an unsigned 64-bit count. Key order carries no meaning (a real document's object keys
arrive sorted).

| Field | Meaning |
| --- | --- |
| `strategies.debug_state_every_hit` | Exact bound contexts served by the `_dl_debug_state` hook on every hit. The only strategy that leaves no completeness gap. |
| `strategies.dlopen_return` | **Structurally zero in this build.** The key is always published, but this slice attaches `_dl_debug_state` only and has no `dlopen_return` product path at all, so nothing can increment it. Read a zero here as "this strategy does not exist yet", not as "it was available and unused". |
| `strategies.unavailable` | Contexts with no usable loader binding. Forces `PARTIAL`. |
| `dlopen_timing.*` | One classification for each exact bound context whose load kind is an ordinary `dlopen`: `qualified_pre_constructor`, `known_pre_relocation`, `unproven`, `none`, `pause_protected`. `qualified_pre_constructor` and `pause_protected` are not gaps. `pause_protected`: an owned `run` whose confirmed pause held every loader hit of the context and every table it published until that table's probes were attached, so no call through the table ran unobserved. Any hit, deferred scan or attach that happened while the child ran, and any unconfirmed cycle, leaves the context `unproven`. |
| `initial_set_timing.*` | The same five classifications for the owned run's pre-exec initial-set context. |
| `initial_set_capture.eligible` / `.none` / `.pause_protected` | Whether an owned `run` could capture its child's initial provider set before the child's first constructor ran (`eligible`), could not (`none`, forces `PARTIAL`), or had it held by its pause as above (`pause_protected`, not a gap). |
| `hits` | Scoped BPF debug-state hit counter, incremented before ring reservation and never derived from received-record counts. A hit is not a loss: this counter alone never changes the verdict. |
| `benign_hits` | Loader hits whose records resolved benignly: accepted, scan complete, no new provider module, no suspicious close — or pause-protected (the pause, not the scan, is the proof). Never above `hits`; the checker refuses the document when it is. |
| `state_read_failures` | The separate BPF counter for `_r_debug.r_state` reads. There is no second public copy of it, in this object or beside it. |

With the empty compiled-in timing catalog this build ships, only `unproven`,
`none` and `pause_protected` are reachable in either timing group, and
`initial_set_capture.eligible` is unreachable. A dlopen timing class is a gap
only while a hit is unaccounted: an armed loader that never fired cannot have
missed a late provider's first call, and a hit whose record resolved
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
event that no confirmed pause owner protected. Documents publish it as
`unprotected_live_windows` (0 or 1) and name it among
`gap_classes.observation.causes`. The value is an inference; both of its
inputs are public.

It is worth stating plainly how the value is obtained: the implementation
treats a capture as having had an unprotected live window when a loader hit
is unaccounted — `loader_discovery.hits` above `benign_hits` — and `pause`
is not `sigstop`: "an
unresolved live window happened at all, and no confirmed pause owner protected
it". That is a capture-level approximation of a per-module condition, and it
is inexact in one remaining direction: under-inclusive, because the
export-event lane can establish a first required key without incrementing
`hits`. Hits whose records resolve benignly do not count as windows. It can
only ever downgrade a verdict, never raise one, and it is expected to be replaced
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
| `mechanism_id_overflow` | Mechanism observations shed because the per-id table already held 256 distinct ids, one count per shed observation. Forces `PARTIAL`. |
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
  only while a hit is unaccounted: `benign_hits < hits`),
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
| `module` | `{dev, ino, sha256}` of the module these counts belong to, matching one `capture.modules[]` entry (its `sha256` may be `null` on the same terms), and `layer` when two files share those three (see the layer marker on `evidence.discovery[]`); `null` when the owner is not knowable — see the exclusive relation below. |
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

Documents can additionally describe the accepted counter read and
its availability in optional `evidence.counter_collection` metadata, documented
below. Timing capability alone does not prove that a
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
| `mechanism`, `mechanism_hex` | 64-bit mechanism id. Registered ids are admitted by the capture policy (finite published registry membership); unregistered ids are listed as bare numbers with counts (see `registered`). |
| `name` | The `CKM_*` name when the id is a known standard or listed vendor mechanism, else null, never guessed. Display only: naming never affects counts, publication or row presence. |
| `registered` | `true` when the BPF return path found the id in `MECH_SHAPE`, `false` for an unregistered publication (numeric id plus call/error counts only, never decoded; a listed vendor id additionally carries its display-only name). |
| `ops` | Operation categories observed for this id. |
| `calls`, `errors` | Event-derived semantic calls and non-success final results. |
| `latency_ns` | Always the histogram object shape, independent of function timing availability; async semantic latency spans pending entry to completion. |
| `params` | Always `null` under the default `allowlisted` policy. A separately enabled unsafe diagnostic capture may contain distinct decoded parameter combinations with counts. |
| `params_omitted` | Present exactly when `params` is `null`: `policy` (the `allowlisted` policy disables parameter decoding), `no_shape` (no diagnostic shape is published for this id; decoding was not attempted) or `decode_failed` (a shape exists but every decode attempt failed). A `null` never means "no parameters were passed". |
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
`mechanism_hex`), calls and errors; and
`name` and `registered` with the same meaning as the `mechanisms[]`
fields.

## Partly attached modules

A `modules_skipped[]` row can also name a module attached in part: a module new to a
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

The `functions[].latency_ns` timing-availability shapes: counts has null timing, timestamps has measured total/max and null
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
 Mode and positive generation identify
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
the unread evidence cells). All four keys are always present. Zeros in the rows are unknown, not exact,
whenever this object is present. Like `counter_collection`, it adds
`legacy_collection` to the observation gap causes and requires `PARTIAL`
with `verdict_detail: "concrete_gap"`. The terminal trace `EVIDENCE` object
carries it by the same rule.

Every evidence object carries a required `ring_accounting` object with
the per-ring cross-check accounts (`discovery`, `events`; a ring is
absent when it has no counters in the build or mode, which is unknown,
never zero).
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
counter never saw is a named gap, never zero loss. 

When a metrics+counter capture carries an endpoint selection (`--select-endpoint`),
the terminal evidence also contains an optional additive `selected_detail`
envelope. Captures without the flag omit it. Its keys are `selection` (the
requested endpoint plus its resolved slot, or the named refusal when the
resolve attempt failed or the window voided), `events` (always empty), and
the close products `aggregate` and `detail`, which are absent until a window
closes with recorded detail deltas.
The envelope never merges into `counter_summary` — aggregate and detail
ledgers stay independent, so promotion and demotion cannot double-count.
If any resolve step cannot complete, or the window voids (exec of the
watched process, slot retirement, capture loss, or an unclean close
boundary), the envelope names the refusal and the aggregate alone
carries the capture.

The envelope's nested shape is closed. `selection` always names `endpoint`
and carries `slot` together with `file_offset` exactly when the name
resolved, the slot group's `names`, and a finite `refusal` word
(`endpoint_unknown`, `broad_plan_topology`, `broad_not_counter`,
`broad_stopping`, `not_published`, `quarantined`, `budget`, or
`promotion_` followed by `endpoint_ambiguous`, `scope_unsupported`,
`unknown_caller`, `caller_retired` or `caller_changed`). A resolved
selection may still carry a refusal for a later step the host could not
complete. The selection record never publishes process identity: there is
no PID/TID field. `events` is always present and always empty.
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
as before. 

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
and an unproven omission keeps its `skipped` row as before. 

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
publication. Unregistered ids are public constants, so documents
list each 32-bit one as a bare hex number with its call/error counts
(`params: null`, never decoded; a listed vendor id additionally
carries its display-only name) instead of only the
`evidence.unregistered_mechanisms`
total, which still counts every occurrence. Ids above `0xFFFFFFFF`
count in the total only.  `cgroups[].mechanisms[]` rows carry the same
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
ids publish by number as before. 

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
JSON rows carry the numeric id (`mechanism`) beside the name.  The per-id table holds 256 distinct ids per capture; shed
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

Both lanes include `attach_backend`: the existing Session's
`selection`, `fallback`, and `scope_filter` metadata. This disclosure does not
add selection verdict authority to metrics.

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
evidence keys are unchanged (top-level stays open). 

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
  exactly `present`, `outside_module`, `legacy_absent`, or `unresolved`.
  `legacy_absent` is a known absent optional export; it does not assert a
  provider-version requirement, and is used regardless of table metadata.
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
  never names a provider path or a process. Under `--pid`, the kernel pid filter was not
  proven; or the kernel refused the uprobe-multi attach; or a file on an overlay
  could not be hooked with uprobe-multi safely on this kernel (KI-67 in the known
  limitations).
- `scope_filter`: what keeps programs out that are not to be watched. Under
  `--pid` it is `kernel-pid+bpf` when the
  uprobe-multi links name the target, which the probe allows only after it
  proves that the kernel pid filter covers every thread of the named process
  and no other process. It is `perf-task+bpf` when each per-offset link is
  bound to the target's task. Under `--cgroup` and for `run` it is `bpf-cgroup`:
  the hooks are for all processes, and the program in the kernel checks the
  cgroup. It is `null` under `--system`, where nobody is kept out.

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
one line with it. 

`unseen_programs` names the programs that nobody read, so their calls may be
missing. `inventory` counts them the same way, in its gap row `programs not
read, calls may be missing`. The object has five fields:

- `ended_unread`: programs, forked children included, that ended before
  p11scope could read them. Kernel threads do not count.
- `alive_at_end`: programs that still ran unread when the capture ended.
- `not_tracked`: programs that could not be followed, because there was no room
  for them or the time of their end is not known. An upper limit: one of them
  can be counted already, or be read later.
- `ended_unread_pids`, `alive_at_end_pids`: the process numbers of the first
  two, in order, at most 1,024 of each.

All are zero with exact PID scope, which counts nobody else.
`pid_descendant_gaps` is the sum of the three counts and
`pid_descendant_gaps_admitted`.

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
a walk but never scanned land in the remainder too. The text row names
the two apart (`<n> programs ended before p11scope could read them (pids
...); <n> programs read only after they started`); the total still gates the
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
bucket-upper-bound `p50_ms`/`p99_ms` (the exact maximum above the last bucket,
32,768 ms), exact `max_ms` agreeing with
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
absent on every ordinary row.

`run` can tell a second pair apart. When a container changes the mode, owner
or time of a library, it gets a copy with the same `{dev, ino, sha256}`,
while programs that loaded the library before keep the old file. The row of
the copy carries `"layer": "changed_copy"`, the row of the old file none.

`functions[].module` and `mechanisms[].by_module[].module` repeat the
`layer` of their row, so the counts of the two files can be told apart.
`functions[].module` joins to either
row by identity, so stale-mapping calls count on the lower edge and fresh
calls on the upper edge. `capture.modules[]` stays the identity-only
projection and carries no `layer` key. The lowerdir host paths that
produced the lower candidates are never published. Verbose text marks the
lower file's function rows `(file before copy-up)`; concise text shows
the same counts unmarked.

`run` can prove the copy at the moment a program loads it, also when no
program with the file from before is left. The row of that copy has the merge
path followed by ` (changed copy)`.

## Residual additions: terminal verdict, override, handoff, environment, PID namespace

These fields are always present in every profile, metrics, and terminal
trace evidence object.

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
  of `gap_classes` alone. So clean, names-withheld, and lossy runs
  read differently; `completeness` is `PARTIAL` for all but `clean_proven`,
  which is `COMPLETE`.
- `child_programs_not_included` is present only when the process of `--pid`
  had child programs, which that scope leaves out: their number, or `null` when
  they ended too fast to be counted. It does not make the report `PARTIAL`.
- `calls_before_hooks` is present when a program had a library mapped before
  its hooks were set, or could use one before all its functions were hooked.
  It holds the same sentences that the text report prints.
- `calls_behind_doubts` is present when some row is in doubt:
  `unread_calls` (the arguments were not read), `aliased_calls` (the address
  has more than one name) and `shared_calls` (two provider files claim the
  function). `semantic_unverified_slots`, `aliased` and `module_ambiguous`
  are gap causes only when their number here is not zero. `unnamed_calls`
  is present when calls fell on a function that has no name at all; the cause
  `unnamed_functions` follows it, in every mode.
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
  `selection_count_only` tuple. `semantic_unverified_slots`, `aliased` and
  `module_ambiguous` are causes only when a function they concern was called
  (for the first: and had arguments that were not read); otherwise they are
  notes in the text report and the counters alone in the JSON.
  `semantics` is `complete`, `degraded`, or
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
  inputs.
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
`exports` and the `exports_agreeing` count (see the `tables[]`
and `functions[]` rows above). Export linkage presents standard names only: scan-found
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
authorized name displaces both `unknown` and its reasons. The `functions[]` item shape stays open and the key stays optional.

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
The `functions[]` item shape stays open and the key stays optional.

## Return-code names on `functions[]` rows

Every `functions[]` row carries `rv_names`: the `CKR_*` names for the
row's `rv_counts` keys that have a registered name, keyed by the same
16-digit hex strings (`"0x00000000000000a0": "CKR_PIN_INCORRECT"`).
Unregistered (vendor) codes are absent from `rv_names` — their
`rv_counts` hex key is the verbatim rendering, never a guessed name.
`rv_names` is always present (possibly `{}`) in both lanes; it is
render-time presentation of the already-captured full-width `CK_RV`
values through the same lookup trace lines use. The `functions[]` item shape stays open.

The live text report explains each row's ERR count the same way: an
`ERROR REASONS:` section after the function table lists one
`NAME: CKR_X xN, …` line per function with errors, in table order.
Concise text keeps the top three reasons by count with an `and N more`
tail; `-v` lists every distinct code. `CKR_OK` and `CKR_PENDING` are
never reasons. A function with errors but no error breakdown in
`rv_counts` (the return-value table read failed) reads
`NAME: N errors (return-code breakdown unavailable)`: a named gap,
never a stopped view. Captures without failures render no section.

## Totals over providers: `layer_totals`

Every provider keeps all its calls. A call that one provider passes on to
another is counted at each, and who made a call is not recorded.

Top-level `layer_totals` (always present in both v3 documents, metrics and
profile):

- `logical`: completed calls, returned errors and entries without a return
  over all providers. Each value is the sum of the same field over
  `functions[]`. With more than one provider this can be more than the calls
  the programs made.
- `made_by_recorded`: `false`. Says that the totals do not tell who made a
  call.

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
undescribed there (even `logical` is prose-only), so
`internal` joins them in this document. 

## Per-provider mechanism counts

Every `mechanisms[]` row carries `by_module`: the row's `calls`/`errors`
partitioned by provider module, one entry per sole-owner module in
module-id order, each `{module: {dev, ino, sha256}, calls, errors}`, with `layer` in
`module` where the owner has one.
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
carry no `mechanisms[]` and gain nothing here. 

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
each process was alive; a live cgroup always resolves live. The `cgroups[]` item shape stays open. The `-v` final frame renders the same rows as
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
`verdict_detail` = `concrete_gap`.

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
diagnostics only. 

## Completeness and terminal trace

Any truncation, uncovered provider, export status other than `present`,
`legacy_absent`, count-only tuple, successful tuple with `none` authority,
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
closed exact key set. Unknown fields are rejected.

## Never-stop gap reasons

`evidence.skipped[]` has three further finite reasons.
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

Deep-scan selection gaps file under the discovery subject with one
finite reason.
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
reasons. Each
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
- `the hook that finds libraries opened later could not be set`: the hook in the dynamic loader of a program was
  refused, or the loader has no place for it. Libraries that the program
  opens later are found only by a later look, so their first calls can be
  missing. One row per capture, whatever the number of programs.
- `the hook that finds libraries opened later could not be set: the loader is on an overlay and its file below was not found`:
  the same, where this kernel could crash if a hook on the loader's overlay were
  removed.
- `a program got a function list that p11scope did not see; calls of functions that only this list has may be missing`:
  only in metrics reports; the others say it in `interface_selection`. A getter
  handed out a list more often than its hook saw one: the hook was set later than
  the call, or the program is a forked child without hooks of its own. One row per
  capture.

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
finite reason.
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
the twenty-four reasons below:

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
  tables or interfaces. Of a file with too many unnamed tables only
  those are used that an interface names. A living process that uses the
  file is scanned as before.
- `a learned provider file became shorter or unreadable while p11scope
  searched it for function tables; calls through a table it did not
  reach may be missing`: the file was changed in its place, or its
  disk or server failed. A living process that uses the file is scanned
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
- `the kernel did not say which file a learned provider in a container
  is; it got no hooks, so its calls are missing`: in a container a
  changed library and its original can have the same number. Only the
  kernel can tell them apart, and it gave no answer for this file.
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
- `a provider file was rewritten during the capture and --module-only has not hooked its new bytes; its calls from then on are not counted`: a
  listed file that was written over is read and hooked again once its new
  bytes hold still; the row stays while that has not worked.
- `a provider file changed during the capture and its bytes were not read again; its hooks stayed, and calls since the change may be calls of other bytes`: only its times or its
  mode are known to have changed.
- `a program loaded a changed copy of a provider file while another program still used the file from before; both have one number, and calls through one of them are missing until it was hooked as well`: a container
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
  failed; loss is unproven"}`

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


`evidence.snapshot_failure` (string, optional, absent unless the
terminal published without any aggregate snapshot) names the read that
never landed, in the `counter_collection` failure vocabulary plus the
two legacy read steps (`legacy_slots`, `legacy_kernel`) and the
untyped-collection fallback (`unavailable`). The document then carries
an empty `functions` array — aggregate zeros are unknown, not measured
— and forces `PARTIAL` via the `snapshot_failure` gap cause with
`verdict_detail: "concrete_gap"`; no `counter_collection` object
accompanies it (no read was ever accepted), while the legacy path
carries its all-unknown `legacy_collection` object. 

## Machine-readable schema

A machine-readable JSON Schema for live v3 documents ships beside this file
(`observed-profile-v3.schema.json`); it pins the closed evidence key sets
per lane, the required enums, and the `lane` discriminator. It is a
consumer aid: the release oracle (`scripts/check-capture-evidence.py`) is the
enforcement behind it, and `tests/python/test_schema_json.py` keeps the two
in agreement.

## Privacy boundary

No PIN, key material, raw session handle, arbitrary buffer, label/id value,
signature, plaintext/ciphertext, IV/AAD bytes, or unrestricted mechanism/
attribute parameter bytes appear in either document. See
[`docs/privacy/allowlist-v1.md`](../privacy/allowlist-v1.md).
