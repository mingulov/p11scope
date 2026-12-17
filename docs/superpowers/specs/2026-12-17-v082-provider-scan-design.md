<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# One bounded provider scan for Linux x86 and AArch64

**Proposed for v0.8.2 · 2026-12-17** · [Implementation plan](../plans/2026-12-17-v082-provider-scan-plan.md)

## Intent

A provider can put the version word of a function table on one readable page
and its entries on the next. Changing protection on the second page must
neither hide the table nor turn a 104-slot table into a 68-slot prefix.
Losing an interface while keeping its table is equally consequential.
Interface linkage, table count and the quality of the scan feed different
decisions in [plan lowering](../../../src/plan/build_lower.rs).

**Make the result invariant under partitioning.** Given the same eligible
bytes, target layout, mappings of function targets and completed checks,
changing a mapping boundary, read size or pass boundary must preserve the
ordered tables, links, offsets, flags and coverage verdict. This applies
when a boundary changes no other evidence. The separately bounded name read
deliberately ends at its first mapping. A different name classification,
additional I/O charges or a real stop must remain visible.

This is a heuristic about a particular observed view. It proves neither
who loaded a file nor which function ran. Leave provider selection, process
custody, overload policy, PKCS#11 attestation, call attribution and the
capture schema in their current owners. No scan of anonymous memory, new
provider execution, per-event abstraction or general search through
instructions. Fixing omissions on x86 is a deliberate release change. The
crate swaps have their own behavior-equivalence checkpoint.

## Challenge the four changes

| Proposed correction | Strongest objection | Decision and observable result |
| --- | --- | --- |
| Join split tables | Joining just two buffers still loses a later ordinal anchor, an overlap at a budget cut or a dependency crossing the next mapping. Joining by file offsets can assemble a table that never existed. Re-reading every prefix can spend the whole pass. | **Keep the result, replace the fix.** Give each aligned start a window with one compatible image placement across every contributing byte. A real end can still support a legacy prefix. A buffer end cannot. Full late entries survive. |
| Join split interfaces | A second stitcher doubles the boundary rules. Zero filling a missing flags word invents a valid flag. The target can appear later, change on replay or be removed by overlap resolution. Reading through to the end of a name widens a different contract. | **Merge with the table rule.** Require three actual target words with one placement. Link by the current table address after reconciliation. Recheck deferred triples and preserve the name bound. An early interface can name a late table. |
| Search data mapped executable | Treating all executable pages as data admits instructions, padding and metadata lookalikes. Selecting just executable ELF segments misses ordinary data given execute permission. Requiring sections for every ordinary read loses real zero-filled data. A second sweep duplicates I/O and budget state. | **Change eligibility, drop the separate executable sweep.** Classify file regions once, then intersect with each current mapping. Admit described data in either permission direction. Preserve ordinary file-backed data. Unknown executable contents leave a gap. |
| Track each copy | A union by file offset hides unreadable or differently relocated copies. A table per guessed loader instance is also wrong. Linux gives no instance ID here. Crossing every section with every mapping or keeping a bitmap per byte is too expensive. | **Keep the obligation, change its representation.** Check described extent coverage once and visit every actual address occurrence. Keep bounded progress in address order. One unreadable copy leaves the good rows plus a gap. Another copy cannot pay for it. |

The counterexamples have two independent causes. In the baseline
[bracket](../../../src/discovery/scan/bracket.rs) at lines 1562–1608,
1936–2008, 2013–2089 and 2223–2329, readable non-executable mappings are
separate snapshots. [Decode](../../../src/discovery/scan/decode.rs) at
513–525 and 1512 needs the extent in one snapshot. Even a successful join
would fail the single-mapping dependency check at 1719–1723. The closing
comparison at 1768–1786 also repeats the old data filter for empty modules.
A fix at any one of these sites leaves the class open.

### What constrains a split

| Evidence | Consequence for this design |
| --- | --- |
| Linux [maps fields](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html) describe ranges, current permissions, file offsets and backing. A [private mapping](https://man7.org/linux/man-pages/man2/mmap.2.html) is copy-on-write. | Two addresses for one file offset can contain different pointer words. Neither adjacency, a pathname, a device/inode pair nor a common offset establishes common loader provenance. |
| [mprotect(2)](https://man7.org/linux/man-pages/man2/mprotect.2.html) gives the example of splitting a region into three. Linux 6.12 [mprotect_fixup](https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/mprotect.c) calls [vma_modify_flags](https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/vma.c), whose common path tries a merge and can split at either boundary. | A permission change operates on pages. It need not respect a C object. Moving the object relative to a page boundary exercises each interior word split. Arbitrary byte cuts in the tests model reader or classification boundaries. |
| The ELF [program headers](https://gabi.xinuos.com/elf/07-pheader.html) describe page congruence, initialized bytes and a zero-filled tail. A text segment can contain data. [Section flags](https://gabi.xinuos.com/elf/03-sheader.html) describe allocation and instructions. The [ELF header](https://gabi.xinuos.com/elf/02-eheader.html) permits an absent section table. | Neither one mapping per LOAD nor one section per table follows. A missing section table gives no evidence that an executable region contains only instructions. Section names alone confer no authority. |
| As an implementation example, glibc 2.40 [maps file pieces, protects holes and zeroes the tail](https://raw.githubusercontent.com/bminor/glibc/glibc-2.40/elf/dl-map-segments.h) in `_dl_map_segments`. Further zero pages may be anonymous. [`_dl_protect_relro`](https://raw.githubusercontent.com/bminor/glibc/glibc-2.40/elf/dl-reloc.c) rounds both endpoints down to pages and can make a subrange read-only after relocation. | A split can be entirely readable. A hole can be deliberate. This example does not predict where a particular provider stores a table, or require another loader to behave like glibc. |
| The [Linux 6.12 proc documentation](https://raw.githubusercontent.com/torvalds/linux/v6.12/Documentation/filesystems/proc.rst) describes ordered, non-overlapping output and the race across reads. | Recheck the view, inventory and dependencies on exit. Even matching snapshots cannot make private contents immutable or rule out a change and reversal between reads. Never promise an atomic memory snapshot. |

### Limits on the corrections

Each change has a failure mode even when its positive fixture passes.

* Two independent objects placed end to end by the **same** provider
  can resemble a table. Require one placement and every existing
  version, ordinal, executable-target and overlap check. Keep any
  result under the original scan authority. Splitting a mapping creates no new trust.
* A random word can equal a table address. A compatible triple remains
  a structural candidate. The same-object name rule and final link
  check must run even on cache hits. Delay name I/O until the triple
  qualifies. Charge even a failed lookup.
* ELF describes file layout. It cannot certify relocated contents,
  actual loader use or the absence of an object hidden in instructions.
  Narrow the executable extension to data the structure can identify.
  Accept the documented blind spot for code and padding.
* A provider can legitimately map a subset for another purpose. Counting
  every alias as another whole load would invent gaps. Check only actual
  intersections per alias and the required file union once per subject.
  This conservative policy can still report incomplete coverage on an
  intentionally partial view. Measure that cost alongside recovered rows.

## Approaches

1. **Patch both sweeps in the application.** Fewer moves initially. Two
   overlapping filters, progress records and replay paths would have to
   agree about every mixed boundary. The crate step would then move them.
2. **Add a provider-discovery crate.** It could isolate a large runtime.
   Here it would need the manifest's layout vocabulary, another dependency
   edge, feature and packaging rules, or an application dependency to reach
   the budget and pins. There is no independent runtime to extract.
3. **Choose a provider scan module in `p11scope-manifest`.** Its existing
   [dependencies](../../../crates/manifest/Cargo.toml) include the table
   catalogue and its `identify` feature already serves file-backed
   discovery. Move the structural scanner there in full. Keep generic file
   facts and Linux mechanisms below it and the paced observer above it.
   The cost is a real extraction and explicit adapters. It leaves one
   algorithm to test across targets and no new workspace member.

## Owners and proposed API

The following names describe the proposed interfaces. The
[manifest entry point](../../../crates/manifest/src/lib.rs) currently has
no provider scan module. `scopekit-elf` is a prerequisite of this change.

| Owner | Owns | Boundary |
| --- | --- | --- |
| `scopekit-elf::{loader_view,regions}` | Metered held-file input, one checked translation, load ranges, section and program claims, zero fill, code, exclusions and uncertainty. One normalization for all reader forms. | Bounded facts about the held object, independent of paths, process identity, PKCS#11 and current permissions. |
| `scopekit-procfs::maps`, heldfile and identity owners | Strict map parser/index, metered primitives, held descriptor, mapped identity, change stamp, process and mount proofs in their respective owners. | Use the accepted swap interfaces. The observer must obtain a stronger range binding where the existing group guard is insufficient. Never manufacture a proof from a map key. |
| `p11scope_manifest::provider_scan` under `identify` | Select eligible process pieces from those facts, track each copy, own both sweeps, ordinal anchors, candidate precedence, exact extents, dependencies, deferred links, checkpoints and typed results. | Pure decisions over borrowed evidence and a bounded I/O adapter. No file opening, helper invocation, system call, PID lookup, clock or renderer. No serde on private scan state. |
| `scopekit-credit` | [Credit, permits, stride and metered collections](../../../crates/shared/scopekit-credit/src/lib.rs). | Supplies primitives. The [pass owner](../../../src/discovery/scan_pass.rs) still grants work, byte, retention, time and cardinality allowances and advances passes. |
| Observer | Select views, prove each admitted range, open and close the bracket, implement charged reads, store the opaque cursor, reconcile and publish. Keep proof provenance through installed descriptors. | The old scan module becomes an adapter. No second decoder, eligibility predicate, coverage accumulator or architecture switch there. The offline helper remains a separate consumer. |

### Data flow

Use one rule for an initial decision, a continuation and a replay.
**Keep the reason for a decision with the observation it supports.**
The observer can publish a discovered row without gaining permission to
use its contents for semantics. A changed input cancels every decision
that needed it, including a decision that no rival exists.

```text
metered held file -> screening facts -> selected file -> RegionFacts
opening view + range bindings + validated Target -> Subject
Subject + RegionFacts + request -> Scan -> Pending
Pending + fresh closing evidence -> Checked | Unconfirmed | Changed
checked row or checked set -> policy -> delta -> installed descriptors
observations + outstanding causes -> inventory and coverage
```

| Proposed operation | Contract |
| --- | --- |
| `begin_pending(filing, request, candidate) -> Lease` | The observer alone reserves custody. `resume` borrows a matching live lease. `promote` consumes it once with proof. The structural API sees only opaque checked subjects. |
| `FileBuild::advance(input, work) -> FileStep` | The ELF owner starts **before** the first header probe. A request for screening, then regions on the chosen open, drives one stepped parser. Return a paid continuation, bounded facts or a typed refusal. |
| `bind_ranges(group, winner, view, grant) -> Bindings` | Observer identity owner returns a key-wide proof with scope, or an ordered verdict for **each** range against the chosen held file. Include unresolved occurrences. |
| `Scan::begin(subject, facts, target, request, checkpoint)` | Check key and provenance. Borrow the complete view index, range verdicts, validated geometry, exports and file facts. A checkpoint is opaque outside the scanner. Planning itself is stepped. |
| `Scan::advance(access) -> Step` | Return `More` only for paid progress, `Yield(cause, pending)` or `Done(pending)`. `Access` supplies work, a bounded positioned read, admission and space reservation. A read needs a scanner-issued slice, purpose and destination. The adapter cannot widen it. |
| `Scan::close(pending, closing_view, access) -> Validation` | Check exactly the supporting observations. A checked link and a checked set have different preconditions. On a cut return an unconfirmed checkpoint. A proved change takes precedence. |
| `Checkpoint::{retained_bytes,progress}` | Expose charged size and the comparable layout, phase and first unpaid substep to the pass store. Never keep a borrowed slice or a raw target window across a pass. |
| `apply_scan(validation, module) -> ScanAssessment` | Carry observations, private row and set proofs, typed losses and scheduling state together. Only the observer supplies policy, makes a carry decision and projects public fields. |

Use private constructors for checked pieces and proofs. A subject identifies
the original view, request and image evidence, mount namespace, held file
and change stamp, mapped key, layer, target and page geometry. Check all
of them on use. A live return has its own authority. It can reuse
`pkcs11-module` layouts and ordinals without authorizing any scan around it.

Use concrete PKCS#11 records. No shared crate needs a provider trait.
Manifest-only parsing stays available without `identify`. The adapter
retains the grant and its permits. The manifest needs no new direct
credit dependency.

### One lifetime rule for the observer

**Use evidence only while its owner still holds the exact generation
that issued it, for the decision that it supports.** History can explain
an observation after that point. It cannot authorize a read, a layout
claim or a semantic consumer. Keep the generation private to userspace.
It expresses observed continuity only. It cannot detect an unsampled
exec, unmap or change to writable data.

Use one observer check, including on resumption, merge, index moves
and installation. Store a non-reused local generation in the owning
entry and use an opaque reference scoped to that owner. Compare owner
identity, generation, phase, exact subject and purpose. No equality
by number across owners, pointer reuse, narrowing, wrap or digest alone.
Retire on exhaustion.
Index by existing keys for speed and compare the full identity on a hit.
A copied reference can request a check. Only the owner can advance or
invalidate the entry. No new registry, global scan counter or per-event
lookup. Independent occurrences can advance independently.

A history match answers where to record an observation. Within a view
use the proven file and layer, address, placement and row equality.
A fresh request can update that same row without adding a copy per
request. The authority check additionally requires the producing
request and the current decision generation. Even **within** one
request, a recheck that replaces a decision retires its previous
generation and all dependent permissions. Check the generation of
each contributing row when checking a link or set. Invalidate dependent
proofs before replacing a row. Consumers check the resulting reference, so
lowering a hundred slots does not walk the whole set a hundred times.
Reject late completions from an earlier attempt. No consumer may
reconstruct these references from history.

| Lifetime of one decision | Owner and permitted use |
| --- | --- |
| Candidate | The handle table holds the exact open and its charge. A continuation also names the request, process/view domain, candidate and opening stamp. No assumed winner, sharing, layout, link or policy authority. |
| Selected | Selection fixes the original, layer and mapping evidence. Use the same held file through the last required check. The scanner borrows the resulting subject. A cut retains work only. |
| Checked | The observer accepts a completed closing decision for the request, view and image, winning open, stamp, target, occurrence (address and placement), derivation and decisive inputs. A layout, association or set must name that decision and its exact supporting rows. A new examination issues fresh evidence even for equal bytes. |
| Installed | The session ties the actual registration and slot incarnation to the accepted support and current pin. Keep independent bases separate. Each must still belong to its own checked subject. Only the existing policy can combine their effects. |
| Withdrawn | Fence affected uses first. Finish or cancel pending work, retire superseded proofs and settle actual link ownership. An old callback, replay, shell or reused slot has no way to revive a grant. |

A continuing parser keeps its generation. A different winning open or
request starts fresh work. Merely queuing it says nothing about the
installed registration. Once new evidence affects the old decision,
apply withdrawal even if the new candidate cannot be committed.
Closing, promotion and installation move custody under a checked
handoff. Recheck on both sides of any call that can lose ownership.
A stop in deep revalidation withdraws the unresolved basis. Keep an
independently checked link on unrelated loss. When fresh proof confirms
the same support, rebind the basis under the same policy checks even
when the descriptor bytes need no change. Preserve a previous basis
without reproof only under the explicit metadata restore below. Keep the work
frontier separate from all permission to use a result.

### Admit the open before it can outlive a call

Extend the [lane's handle table](../../../src/discovery/handle_table.rs)
at 3–7, 213–299 and 443–475 with a private **pending** state. Keep one
filing path and one limit. Today selection can consume the
[lower file](../../../src/discovery/scan/bracket.rs) at 1413–1500 and
leave only its identity and candidate before the closing read at
2461–2506. Pinning can then [open by path](../../../src/discovery/identity/scanned_bind_modules.rs)
at 766–799. Neither a cursor key nor a later open preserves that file.

1. Thread the lane's filing, reserve sample and cancellation guard
   through the scan callback, starting before file input. Keep existing
   short synchronous probes temporary. For a potentially retained open
   apply [the per-open check](../../../src/fd_budget.rs) at 316–333
   **before opening**, including earlier debits, still local opens,
   mount parking and the next open. Repeat for an additional lower
   candidate. Preserve the existing treatment of a missing sample and
   the unreadable-snapshot report where applicable. Never manufacture
   headroom. Reserve scan space before retaining any open, even just
   across groups until the second maps read. A temporary must have
   passed the same checks to move into that space.
2. Count pending plus proven rows against the same table. Scan admission
   uses `cap - reserved` with existing additive trusted protections,
   prune and retry once. The existing limit is 1,000 library handles
   with a separate 128-FD reserve. The 8,192
   [cursor limit](../../../src/discovery/scan_pass.rs) at 92–99 buys
   no file handles. A pending row has one movable owner. Keep it out
   of all share, lookup and lender indexes. A full table may still
   serve an already proven resident under the existing synchronous
   duplicate proof. If proof needs a cut, it needs its own paid row
   or refuses. No temporary file survives a yield outside the table.
3. Store the file once in the observer. A scoped borrow supplies input.
   The cursor names its continuation, never an FD, file or second pin.
   On a lower win, move the actual lower file into custody, invalidate
   the upper generation and re-screen the lower with its own stamp and
   meter. Transfer the row only as the loser closes, charging the
   additional open. If both must survive a cut, reserve both or refuse.
   Charge each new persistent open once to the tick, including a swap.
   Do not also debit it on budget reconciliation, resume or promotion.
   A later sample already includes surviving descriptors.
4. The engine retains its table. Where the
   [collector](../../../src/inspect_system/inventory_cgroup.rs) at
   803–807 and 1155–1181 currently recreates one, move the same lane
   owner alongside the [retained budget](../../../src/discovery/scan/budget.rs)
   at 910–950. Transfer unfinished leases and their exact cursors
   together, once. Reconcile live rows and trusted holds before fresh
   admissions. Keep pass statistics by delta. Do not copy the table
   into a cache or lend across lanes. Protect the next pass's known
   trusted demand before parking. If changed inputs invalidate that
   reservation, cancel the affected continuation with explicit loss.
   No ordinary pressure eviction of unfinished work. One-shot and
   probationary scratch paths return no continuation holding a file.
5. Keep the winner through close. At filing, consume its lease once,
   supplying the held input to the existing proof worker. Preserve
   scope, namespace, change vetoes, two device domains, mapping, digest,
   dependency, final stamp and uniqueness checks. No reacquisition by
   name. Prove against that open before any share. Convert its row
   in place or coalesce under the full
   [lender checks](../../../src/discovery/handle_table.rs) at 516–565.
   On coalescence rebind to the proven resident under those checks and
   release the duplicate. No replay against a substitute file. Start
   a new checked decision if open-specific evidence cannot transfer.
6. Release on refusal, cancellation, stale view, change, retirement,
   eligible cache eviction, dropped handoff and teardown. Release a
   promoted reference only after its last owner, including a retiring
   registration, is done. Close an unparkable open immediately. File
   a pre-pin `ReserveStop` or `BudgetStop` with the existing
   [pin detail and wait policy](../../../src/discovery/identity/scanned_bind.rs)
   at 185–247 and 334–346, terminal on a one-shot lane. Preserve the
   failed subject and unattempted suffix. A failure during proof or
   promotion carries the actual failed step. Retry when admissible, let
   independent work proceed, never claim paid parser progress for
   opening, closing and reopening a prefix. A completed receipt does
   not reserve a pending file indefinitely.

## Eligibility and copy accounting

### Meter the input before parsing

The [snapshot route](../../../src/discovery/scan/cache.rs) at 27–66
already bounds successive reads. Lines 94–130 of the other route estimate
table bytes before trusting a bounded parse. The
[header probe](../../../crates/manifest/src/elf_tables.rs) at 534–566
can lose a partial count. The [raw reader](../../../crates/manifest/src/elf_rawscan.rs)
at 33–39, 203–216 and 593–687 includes direct reads outside its adapter.
A retention ceiling or a proof-hash meter cannot enforce the I/O window.

* Route metadata, EOF checks, header and retention probes, retries,
  ranged and scattered fetches, section-name windows, contiguous
  fallback, snapshot and final stamp through one held-file input.
  Each native attempt has a fresh permit. The remaining object and pass
  allowance clips every data call. Settle moved bytes at return, before
  interpretation, including on partial or later failed operations.
  Keep the existing interruption bound. No unlimited reader parameter.
* The native boundary is one attempt, including `EINTR`. Model it
  on [pread_once](../../../src/process/metered_io.rs) at 448–468.
  Observe native attempts below all adapters. A reader that internally
  retries ([table reader](../../../crates/manifest/src/elf_tables.rs)
  at 548–551) hides charges. Enforce this for every parser, probe,
  fallback and hash input used to prove the scan.
* Remove the scanner's early `eof_at` call. The
  [manifest](../../../crates/manifest/src/identity.rs) at 1035–1045
  and [B4 helper](../../../crates/shared/scopekit-heldfile/src/read.rs)
  at 97–108 deliberately read one byte outside the allowance. Preserve
  their separate contracts. For a held regular provider with reliable
  length, pay for opening metadata and a final independent stamp and
  length on that same file. At zero remaining data bytes issue **no**
  data call. For a sequential whole read, only a fully settled prefix
  ending exactly at the unchanged length can finish at EOF. Stable
  longer input keeps the real limit. Growth, shrink or stamp mismatch
  invalidates the parse even if the last offset matched. A hole in the
  supplied bytes, unexpected zero before length, unreliable length or
  denied metadata cannot prove EOF. Use the actual shortfall, fault,
  change or unconfirmed step. Never infer a complete ranged parse from
  file length. A stamp comparison has its own credit and can yield.
* Track physical bytes, logical table work and hash work separately.
  Preserve header and span gates. A reservation for a parse is neither
  a physical read nor a refund for one. Keep one proof meter for the
  open across all legs. Settle every exit. A fallible name lookup
  yields `Excluded`, `Clear` or `Unknown`. A required unknown GOT or
  other metadata exclusion cannot license an anchor. Denial, stop,
  unknown proof and read fault cannot become a fresh fallback.
  A genuine format-path decline may use the remaining credit only.
* Resume a cut using owned, charged parser state, file ranges already
  supplied, next offset and the original meter balance under the same
  checked open. Keep only the bounded file input required by that parser.
  Key pre-selection work by the held candidate and view under the same
  history and retention limits. This grants no authority over a winner.
  If that state cannot be kept or proved, report the specific refusal.
  Never retain a borrow, restart a paid prefix at each yield, or combine
  stamps. File change discards the partial parse.
* For scan pinning, [the current hash reader](../../../src/discovery/identity/manifest_pin_read.rs)
  at 51–108 can physically reread the paid prefix without a new debit.
  An offset alone cannot authorize that read. Give the held scan input
  a bounded continuation for its digest and any file bytes still
  required by [inspection](../../../crates/manifest/src/identity.rs)
  at 363–401. Continue at the first unsupplied offset on that open.
  Keep the parser and digest on the same settled byte sequence and
  check the final stamp. Count retained bytes against existing limits
  before parking. If a reader needs contiguous bytes that cannot be
  retained, use an equivalent bounded path only where it preserves
  every check, otherwise refuse explicitly. Never repeatedly hash from
  zero, charge a physical reread as free, or transfer an offset between
  opens. Preserve the separate manifest batch contract and the
  existing distinction between scan operation and pin hash budgets.
* Screen hints, hooks and getter eligibility with the existing evidence.
  Resolve copy-up and **re-screen the winning file** before building
  regions and the ordinal index. Reuse its accepted parse. The normal
  screen must still prove all its existing exports and refusals.
  Discarded candidates and metadata-only requests incur zero region
  builds. Share immutable facts by validated unique file stamp, layout,
  requested export set and geometry, with before/after pin checks.
  Charge shared storage once and each reference and use. Preserve
  [nonunique-file restrictions](../../../src/discovery/scan/cache.rs)
  at 1636–1664, including refusal caching. Never share process words.

### Normalize once per held-file version

Build one ordered partition by sweeping checked endpoints. Use the existing
[loader view](../../../crates/manifest/src/loader_view.rs) and both inputs
to [raw scan facts](../../../crates/manifest/src/elf_rawscan.rs) at
125–150, 374–393 and 593–690. The ranged reader must preserve non-LOAD
program claims as well as its [load list](../../../crates/manifest/src/ranged.rs).
A retained prefix is a byte source, never the object's length. Use the
verified file length and bounded positioned reads for missing structural
bytes. Reject short or contradictory tables on the same terms on the
contiguous, ranged, scattered, fallback and cache paths. Keep hash authority,
definition versus resolver and the existing GOT, relocation, header and
zero-fill anchor exclusions independent of data eligibility.

Apply these rules in order.

1. Check arithmetic, file bounds, page congruence and the existing
   plain-layout and dynamic-header requirements. A LOAD has a file
   interval of `p_filesz` bytes, with `p_filesz <= p_memsz`. A virtual
   tail creates no file extent. Preserve the existing disposition for
   malformed objects. Empty claims contribute nothing. Never wrap or clip
   an invalid claim into a valid one.
2. Within each valid LOAD, intersect claims with the **actual overlap**.
   A nonempty file section with both `SHF_ALLOC` and `SHF_EXECINSTR`
   marks instruction bytes. Other valid file sections that actually
   overlap loaded bytes describe non-instruction bytes, including
   non-allocated sections covered by the load. `SHT_NULL` and
   `SHT_NOBITS` create no file data. Include valid file claims of
   `PT_PHDR`, `PT_INTERP`, `PT_DYNAMIC`, `PT_NOTE`, `PT_TLS`,
   `PT_GNU_EH_FRAME`, `PT_GNU_PROPERTY`, `PT_GNU_RELRO`,
   `PT_GNU_SFRAME` and architecture-applicable `PT_ARM_EXIDX`. Ignore
   `PT_NULL`. Apply machine-specific meanings only for that machine.
   LOAD by itself is no data description for an executable view.
   An index into such a region is still subject to the independent
   metadata exclusion for its header or ordinal anchor.
3. Data and instructions claiming the same bytes, an invalid relevant
   extent touching by file **or** virtual range, and uncertain translation
   are unknown there. Keep independently proved data. Poison the affected
   load if the uncertainty cannot be localized, or refuse the object if
   the loader view itself is invalid. No last-writer or data-wins rule.
4. Compute structural trust separately for each LOAD, including an
   ordinary LOAD that might be mapped with X.
   Skip positively identified instructions. Where valid section evidence
   actually describes that load, trust otherwise undescribed linker fill.
   No search for hidden tables there. Without such evidence the
   unclassified part remains unknown, even beside a valid data header or
   a well-described sibling load. A structurally evaluated code-only
   load needs no data read. An unread file is unevaluated. These are
   different states from an empty list of data spans.

Use the LOAD's file-to-virtual translation to check allocated claims.
A virtual overlap alone cannot grant a read. Non-allocated sections
give file evidence only. Keep file offsets and virtual addresses separate
through normalization. A shared file page can appear in more than one LOAD.
When evidence disagrees at the same actual byte, uncertainty wins.
Keep sorted indexes in both domains. Preserve LOAD associations by interval
lookup. Avoid expanding the active set at every endpoint. Classify
header fields only. An ELF layout limits the scope of a heuristic.
It cannot prove that the contents are meaningful pointers.

### Bind the original file at every contributing range

The [group guard](../../../src/discovery/scan/witness.rs) at 844–970
screens candidates. It can accept a missing identity, skip an unavailable
check or remember a single witness. It cannot issue `Bindings`. Keep
that cheap screen and the pin fallback's existing contract separate
from authorization to read. After selection the identity owner takes
four steps.

1. Verify the held file, mapped key in the **mapped** device domain,
   stamp, scope, layer and view. A `WholeKey` proof requires positive
   evidence that the mapped key identifies this one original throughout
   the group, with no contradictory range. Reuse
   [`MappedFile::key_is_identity`](../../../src/discovery/identity/file_proofs_keys.rs)
   at 122–127 and 162–186 on the winner's current self-mapping. This
   checks the mapped identity **and** the restricted filesystem set.
   Require the live pin throughout. Neither `may_retain` nor the
   [FD uniqueness predicate](../../../src/discovery/identity/file_proofs_identity.rs)
   at 194–215 suffices for a Btrfs maps collision or overlay copy-up.
   Unknown filesystems, nonunique keys, split device domains
   and possible mixed originals require the next step.
2. Otherwise preserve the exact range and result for each occurrence.
   Compare the existing per-range file identity to the winning descriptor
   in its own domain. Where equality cannot distinguish originals require
   the existing authorized original-file proof for that range. Batch the
   eligible executable ranges per held candidate through the
   [existing witness](../../../src/discovery/overlay_witness.rs) at
   683–720 and 930–952. Keep individual answers and the eight-query
   limit, including lower candidates. A single success cannot cover
   the rest. No new kernel query for non-executable data or names.
   [V2](../../privacy/allowlist-v2.md) at 29 limits that kernel evidence
   to executable joins. If userspace evidence cannot establish a
   non-executable original, leave it unproved.
3. Issue `Bound(winner)`, `Other` or `Unproved(cause)`. A proven
   stranger retains the existing rejection. When the copy-up protocol
   independently proves different originals, use separate held files,
   facts and groups only where the existing layer contract supports it.
   Never combine them. An ambiguous group that cannot be separated
   refuses. Keep unproved relevant ranges in the inventory as debt,
   outside readable slices. No placement, name, same-provider anchor or
   target proof follows from a skipped or missing check. Preserve
   separately pinned dependency targets and their own identity rules.
4. Repeat the required bindings against the same winner on replay and
   close, even for equal map records. Keep executable kernel evidence
   pass-local. Renew it through the authorized owner when required.
   No pathname reopen of an already held object. Retain the scoped
   overlay module with its `original_file_unproven` gap. Scheduling can
   finish with no unfinished cursor while verification remains false.

Retain each range answer before the
[aggregate verdict](../../../src/discovery/overlay_witness.rs) at
930–954 discards it. Keep the existing aggregate refusal for its
callers. For a single authorized executable batch, selection can also
prove opening **only** for the same winning file, bracket and complete
range list. Otherwise pay for the missing proofs. A direct win needs
one selection query and a lower win in the one-candidate case needs
two. Each needs a fresh winner query at close. Replaying under retained
custody needs a fresh opening and closing pair. In this example the
totals through replay are four and five respectively. A new selection,
additional candidates or retries spend separately. Use the same
[eight-attempt counter](../../../src/discovery/scan/acquire.rs) at
1581–1592 across all phases of one deep scan, including any continuation
of it. Carry spent credit only. An unavailable attempt still spends when
admitted. No ninth call or reset at a phase boundary. Preserve the
collection veto at [the witness owner](../../../src/discovery/overlay_witness.rs)
at 691–696 and the selection-only controls.

An executable join can be sound while an adjacent non-X original is
uncertain. Preserve the module, mark that occurrence `Unproved` with
the identity cause, record incomplete coverage and `PARTIAL`, and issue
zero reads against it. An independently proved link in eligible
executable data still needs all its own checks. No aggregate success,
benign absence text or zero unfinished cursors erases the loss.

### Project into one admitted view

First apply the current scope, hint, hook, exclusion, deleted-file,
copy-up and custody rules. A module-only or metadata-only route must never
start a new memory scan. Preserve [candidate grouping](../../../src/discovery/scan/bracket.rs)
at 60–110. A group is a lookup aid. Each source range must be attributable
to the same proven provider in that view before it contributes.

| File region and observed mapping | Decision |
| --- | --- |
| Described data in a file-backed LOAD, including a non-executable LOAD now mapped executable | Every readable occurrence participates, including R, RW, RX and RWX. A present unreadable occurrence is owed and fails closed, even when another address is readable. |
| Ordinary non-X file-backed data | Include sectionless ordinary LOAD bytes and the file-backed part of the virtual zero tail on the last page up to `p_memsz`. Read process bytes only. An inaccessible occurrence of the same potential data owes `UnreadableCopy`. Do this before filtering on readability. |
| Current X over an ordinary LOAD | Apply the executable structural rule. Only described data can add reads. Skip proved code and trusted fill. Undecidable parts keep a gap. Do not extend into rounded pages or infer data from `PF_W`. |
| Executable LOAD mapped without X | The same executable-load classification applies. Its readable data pays the obligation once. Removing X does not turn its instructions into data. |
| Present unreadable data including `---` and `--x`, or unresolved layout | Keep the specific debt, even beside a good sibling. Never override permissions. An undecidable executable region has layout debt even without a known data claim. |
| No LOADs in an otherwise admitted header | Preserve ordinary non-X mapping-local data and the executable-only no-table control. No new X read. Do not assume placement across mappings. A sectionless executable LOAD is a different case. |
| True hole, unmapped anonymous continuation, foreign or unproved object, instructions or trusted fill | End the run. Do not fetch these bytes. A missing required extent or failed binding still owes its own gap. |

Apply the exclusions first. A present ordinary file-backed intersection
with potential data has the same obligation when readability disappears.
A virtual zero tail never creates file bytes. For a mapped final page
derive its position from the associated LOAD and the actual mapping,
limit it to the page and the virtual zero interval, and preserve the
existing anchor exclusions. No scan into anonymous BSS. Proved instruction
and fill exclusions apply in both permission directions.

Treat mapped file data and coverage as two checks.

* **Extent check.** Merge present file intersections of the selected
  object to find missing starts, interiors or ends of required described
  data. Account for all described data in executable LOADs even if the
  current X bit disappeared, and for described ordinary LOAD data under
  the same rule. Exclude true zero-file tails. A real hole in a required
  file claim remains unresolved. A fully represented but address-disjoint
  claim creates separate runs. That alone causes no loss.
* **Occurrence check.** For every mapping intersecting a required piece,
  translate by checked subtraction from its file offset and addition to
  its start. The private key is the subject, mapping identity, actual
  address interval and its source translation. Require both sweeps and
  the closing check for each occurrence. Count an unreadable interval
  before discarding it from the read stream. Merge overlapping
  descriptions at one address once. A duplicate, subset or differently
  relocated copy at another address is separate work. There is no
  requirement that a partial alias map an entire DSO.

The two checks deliberately distinguish **absent** from **unreadable**.
For example, suppose a required interval has three pages. If the middle
page occurs only at another address, check it there. No table spans the
address gap. If no mapping covers it, report `MissingExtent`. If it is
present twice and only one copy can be read, report `UnreadableCopy`.
The good page still participates at its actual address. A valid partial
alias owes only its own intersections.

The file union answers only whether any required extent is missing. It
can never stand in for the second check. Conversely a missing speculative
loader instance is no evidence of loss. Never infer namespaces or extra
loads from this bookkeeping. Keep the existing separate
`duplicate_exec_load_count` and ambiguity rules for calls.

### One placement per candidate

Address adjacency is necessary. It says nothing about which copy
continues the object. Preserve the underlying LOAD index when normalizing
file intervals. For a candidate, require consecutive eligible addresses
in one bound subject **and** at least one common image placement across
its entire support.

* Split at every change of mapping, eligibility or possible translation.
  For runtime byte `a` and checked file coordinate `f`, a covering LOAD
  supplies virtual position `vaddr + (f - offset)` and candidate bias
  `a - virtual_position`. Use checked widened signed differences,
  target-address limits and the loader's page congruence. A final-page
  zero piece continues its own LOAD's virtual position only. Keep the
  actual per-piece translation. Check the whole interval under the
  plain-layout rules, including its exclusive end.
* Starting at the first piece, intersect those feasible biases with
  every next piece. Equivalently try each distinct initial bias lazily
  and check the implied virtual intervals against the sorted LOAD index.
  One common bias suffices if all read and exclusion decisions agree.
  Divergent eligibility stays unknown. Pairwise matches can be wrong for
  `{p}, {p,q}, {q}` because the full intersection is empty. Never pick
  an arbitrary LOAD.
  For the no-LOAD control use only the original mapping as a local
  placement. A single span may cross any number of read boundaries.
* Require this proof for the complete table decision, including history
  from the header through any late ordinal, extension and refutation,
  and independently for all three words of a triple. Recheck on replay.
  An interface may point to a separate table placement in the same
  proven subject. A function target can be in a dependency.
  Neither one must share the source bias. Link by actual address only.
* Equal repeated file pages in one ordinary LOAD have different biases.
  A backward file jump into a different LOAD can have the **same**
  bias. Test both. A nonempty span without a common placement cannot
  supply a joined row or be silently shortened into a trusted prefix.
  For a plausible crossing whose required support cannot be established
  keep `PlacementUnproven`, preserve independent rows and deny set proof.
  A boundary alone, without a candidate or missing evidence, creates
  no loss. Distinguish a real end from unresolved support or a cut.

Use this check on candidate support, never to merge whole mappings or
to remove an address occurrence from the scan. A failed candidate leaves
later starts eligible. Consistency does not prove common loader origin.
Reject overlapping map records at the parser boundary.

## One window and two logical sweeps

Consider a seven-word excerpt. Letters are complete target words. A bar
is a protection or read boundary. Dots mark bytes outside the run.

```text
eligible memory       ... V a b | c d e f ...
actual addresses          consecutive
source offsets            left    right
table starting at V       check both translations and common bias
interface at b                b   c d
hard break at the bar     no cross-boundary candidate
```

* Align the first start **up in absolute target addresses** by the target
  word width. Preserve partial words inside a run. Discard incomplete
  outer words. Use checked address, length, word and offset operations,
  including the ia32 address limit. Never align by adding fake bytes.
* Walk the run in ascending address order with one scratch buffer.
  On a trigger word check the version header and the existing export
  anchor rule. The latter can point back to an earlier header. Build the
  index of standard definition ordinals by file offset once. To check a
  nonzero word, look up its current address in the sorted map index.
  Require an executable mapping of this object. Translate back to its
  file offset, then try all distinct matching ordinals in the original
  order. This inverts the [current expansion](../../../src/discovery/scan/decode.rs)
  at 1001–1045. It avoids materializing every export at every alias.
  Keep header and anchor-word exclusions independent, including when
  their file translations differ.
* Use `L = table_bytes(layout, 104)`, at most 840 bytes for LP64 or
  420 for ia32. An anchor can need `104 * word_bytes` of history.
  A header can need the rest of `L` ahead. Reserve both margins inside
  the existing read buffer. Own each trigger exactly once. Refill across
  pieces as necessary without resweeping the margin. For triples use the
  same facility with three words. Alignment fragments need at most
  `word_bytes - 1` bytes. No whole-run concatenation or read per start.
* A bulk fill has a single interval of trigger addresses. Carry the
  last history bytes forward and hold the lookahead for the next
  interval. Leave triggers in the lookahead for their own interval.
  Slide only past the lesser of the table and triple frontiers. At a
  real end drain the remaining possible starts. At a hard break clear
  both margins. This works even if a read supplies less than one word.
* Only a proved end of eligibility is a true end. A chunk edge,
  short supply, time slice or exhausted allowance is a pending decision.
  Distinguish the existing mislabelled 3.x, unknown-version and proven
  short-prefix rules from an unpaid tail. Never downgrade a previously
  full row on a short read. Preserve null slots, strict tail refutation,
  count-only evidence and the exact 67/68/92/104 catalogues.

### Keep the derivation through final ordering

`CandidateProof` is private. Record the start, layout, placement support,
header version, optional declared extent, offered extent and why it
ended, usable length, nulls, resolved entries, unpinned facts, and the
first decisive tail failure with its ordinal. Keep two derivations.

* `Direct(surface, strict_tail)` for a validated version walk, including
  a known prefix for a future minor or an observed short legacy prefix.
* `Anchored(ordinal, limit, definition, header_check, word_check)` for
  recovery by an own executable definition. Recheck that exact position,
  source translations, both metadata exclusions and export ownership.
  Use the catalogue ceiling 68, 92 or 104 selected by the ordinal
  and the actual available words. A declaration can be absent or
  shorter than this independent recovery. Ordinal 103 can support 104
  slots even with an unknown major or a legacy header.

One decision routine handles new, staged and completed inputs. Replay
reconstructs the **evidence required by the derivation**, including the
declared tail when applicable, through the same bounded pieces. A version
lookup or the string `known_prefix` cannot recover it. The published file
offset denotes the header only. Re-evaluate the exact witness on changed
inputs. Retire a divergent row, its exclusions of other candidates and
dependent links. Loss of a proof never promotes the weaker interpretation.

Settle competitors in total order within the subject. Rank direct before
anchored, then greater usable byte length, then lower address, then
canonical trigger and ordinal order. Collapse actual duplicates at one
start, keeping the strongest proof. Keep independently anchored same-start
extensions alongside the stronger prefix. In priority order, reject a
different-start overlap **only against a final survivor**. In the chain
A overlaps B, B overlaps C, A disjoint from C, C above B above A,
keep C and A. Return A then C. B supplies no link and never suppresses A.
Sort survivors by address with priority breaking ties. Rebuild all old
indices from their original proof identities. A fresh address lookup uses
the first survivor at that exact address.

Store charged candidates or compact pending anchor references until
higher-priority outcomes are fixed. An anchor with a proved upper bound
already covered by a final winner can be skipped. An undecided rival
cannot justify skipping. Use a paid ordered index of survivors, avoid
a scan of all prior rows per decision, and apply existing admission and
retention bounds. A cap cannot change precedence. Keep an unresolved
competition incomplete and ineligible instead of selecting a convenient
winner. Test the aliased-export budget as well as the three-row chain.

### Resolve interfaces after tables settle

Visit triple starts alongside the table sweep, in source order. Check
three real words and the whole placement. Preserve full-width flags
including values beyond the two fixture cases. Leave flag policy to
the existing consumer. Filter the target to an aligned possible start
in eligible data of the same subject. Preserve any failed resolution
needed to justify exclusion. Neither validity nor
invalidity of the name is inferred here. Even an earlier target may
lose to a later table. **Defer name I/O and final interface admission
until winners and indices are fixed.**

1. Keep ordered, unique source starts only, including forward references,
   in the charged hint store. A fully checked nonmatch has no interface.
   Match to final table starts, re-reading owed triples on the same
   bounded pieces. Link and deduplicate in source order. Rejected targets
   cost zero name reads. Retire each paid start once.
2. Use **one ordered interval walk**. While hints fit, request just
   their three-word spans. Combine overlapping or touching intervals
   within each eligible piece, split only at the existing buffer,
   allowance, binding or actual supply boundary and preserve shared
   words across fills. Match each hinted start once. Never fetch the
   gap between disjoint spans to save a call.
3. On the first hint-storage denial keep a scalar frontier at the
   earliest unresolved source. Discard only the hints covered by that
   suffix. From there the interval is the eligible suffix and every
   possible start is owed. Finish it once after ranking. Persist that
   mode and the first unpaid start, including across pieces. If the
   frontier itself cannot be kept, file the retention loss. A credit
   cut alone never changes traversal. Skip deferred I/O if the settled
   set has no tables.

This minimizes required bytes first and calls for those bytes second.
Within a piece, a continuous traversal reads at least the union of the
hint spans. If that union is contiguous the same bounded fills suffice.
If it has holes a full traversal adds bytes. There is no separate price
selector, estimate pass or density threshold. The trade-off is an extra
call per disjoint interval in a fragmented case. Charge that cost even
for alternating hints. For `h` ordered hints the union takes `O(h)`
visits plus piece cuts. A storage fallback can read another full bulk
pass. Both modes use the deferred charge class. A short read or stopped
hook settles actual bytes and preserves the owed start.

Keep the [name limit](../../../src/discovery/scan/decode.rs) at 1382–1415
and 1634–1674. Only a selected triple can request a name. Use an admitted
readable same-original mapping with an absolute path. Stop at its first
boundary, NUL or 64 bytes, in calls of at most 32 bytes. A null name
costs no read. A disallowed or foreign address gets no read. A completed
bounded split or lack of NUL yields `unreadable` without read debt.
A positive short read advances and may still reach NUL. Zero or error
before the bound leaves an observed triple with a failed classification,
typed read debt and no exact link. Retry only on the next authorized
re-examination. A renewable budget cut parks that decision for replay.
Recheck the range on closing without another name read. A new replay is
a separate operation. Keep null, foreign, truncated and unreadable
names distinct from an exact standard name. None can grant exact
linkage.

## Closing a scan episode

### Record the inputs to both positive and negative decisions

Before discarding a plausible start, ask which fact ruled it out.
A missing mapping can be the **only** reason a second 2.x table failed.
A non-executable pointer can justify `extension_impossible`. Neither
fact occurs in the surviving entries. Retaining those entries alone
cannot support a claim about the set of tables.

* Keep one ordered interval and gap index per observed view. Save
  charged dependencies on the complete group, source pieces, target
  resolution and pin, ordinal ownership, exclusions, lookup failures,
  tail boundary or refutation, triple, name decision and final ranking.
  Include unsuccessful checks of candidates that could change the result.
  For a conjunction one decisive failure suffices while that failure
  remains valid. An alternative recovery path needs its own decision.
  Reuse the group comparison for local negatives. For example, a word
  outside all eligible table starts cannot become a link just because
  an unrelated mapping changes. Likewise only an own executable
  definition can trigger an anchor. Avoid an external dependency or
  saved source position per ordinary rejected word.
* Record interval IDs with the relevant predicate and bounded source
  position (start, ordinal or triple field). Distinguish unmapped,
  non-X, unusable path, unbound, unpinned and refused. Never store
  arbitrary rejected words. Intern common intervals and gaps. An
  unchanged interval proves the same resolution for the observation.
  If a referenced negative interval splits or changes, recheck the
  decisive input from its permitted **source** and resolve it against
  the new index, or invalidate the affected decision. An unrelated
  change that still leaves a hole at the queried point must pass.
  Never follow a rejected pointer. Failed access or exhausted work
  is unknown, never negative evidence.
* Compare the entire selected group for added, changed and removed
  occurrences even on positive scans. Compare all relevant predicates,
  held stamps and range bindings on fresh close, staged use and completed
  replay. Compare actual records. A digest only accelerates rejection.
  Apply the comparison to all plausible candidates, including the
  failed ones on which a winner or a sole-table claim depends.
  A stop does not erase a known change. An uncheckable fact, including
  lost dependency storage, denies all grants needing it and carries
  a named gap.
* A changed rival, lost link, newly viable tail or disagreement
  invalidates the dependent decision, ordering and link map. Reopen
  that work or require a new examination. Never recertify from an
  unchanged good row. Keep unrelated checked rows. No atomic snapshot
  or detection of every in-place change between samples is claimed.

### Identify the request and its image

The observer distinguishes `Fresh`, `Continue(request)`, explicit
`Confirm` and `Replay(request)`. A fresh deep scan, including a retry
for absent tables, sweeps for additions even with identical maps.
A first empty still needs the independent unheld confirmation where
required. Presentation alone does no scan. A metadata refresh never
starts one. An old receipt describes its observation interval only.

| Route | Sufficient continuity and action |
| --- | --- |
| Scoped Inventory with an already bound native image | Require an independent expected `BoundImage` and fresh `ImageCheck::Exact` on the retained pin in the same live domain at opening, every resumption and publication. Use the [existing guard](../../../src/discovery/inventory/image_guard.rs) at 47–101. Query failure, loss of provenance, retirement or domain revocation withholds reuse. A verified transition retires the old state. |
| Other routes, including PID, Detailed, scan-only, pre-binding, helper-free inspection, and any route without that query | Keep the existing single-bracket observation with original process, view, namespace, held memory source, maps and closing generation checks. It is not an exec token. Use no new kernel reads. Across a cut the cursor can schedule work and recover individually rechecked positives, but absence, exclusion of rivals and uniqueness cannot cross as current evidence. Require one fresh examination within a valid bracket for those claims, otherwise report `ImageUnconfirmed`. |
| A held view or an executable path sample | Preserve holding and release rules. Neither establishes the native image by itself. A changed executable is a veto. Equal names, PID, start time, pidfd liveness, binder history or maps cannot prove continuity. |

This follows the [image contract](../../../src/discovery/inventory.rs)
at 70–105. Do not retain a successful guard answer for later use.
If a same-path exec is unobservable on the second route, a rival behind
a frontier must still be found on the fresh examination or leave a
visible unconfirmed set. Rechecking an individual link after a cut
also needs fresh evidence for competing local starts that could
displace its table. If those checks cannot close together, keep the
link observational. No restart loop when that examination cannot fit.
Invalidate lost or replaced subjects, including all pending links.
Use the existing explicit lifecycle evidence for retirement.

### Progress, validation and publication

Advance three separate stages. A checkpoint records the immutable
subject key and request, phase, first unpaid start or ordered index
position, slot or resolution substep, validation position and outstanding
causes. Keep first-empty, held release and `tables_reprove_below` debt.
A change of key or a retry without new paid work is never progress.

Wire the same positions into [the resume history](../../../src/discovery/scan_pass.rs)
at 184–232, 411–474 and 520–575. The old sweep positions and row count
cannot distinguish validation of A from validation of B. Give each
finite stage an ordered position, including file input, projection,
ranking, deferred work, validation and ready-to-close. Commit only
completed steps, including any safely retained partial step, against
the same work identity and layout. The high-water mark cannot retreat.
Count a stage transition only when its required work has settled.
Keep the existing first-arrival, eviction, completion and churn rules.
A new attempt number, a comparison after a cut, an invalidation, an
alternating layout and a return to a covered prefix cannot earn passes.
The request ID scopes proof reuse and cannot reset covered ground.
An explicit scan can use its own scheduling opportunity. If a previously
completed layout needs several windows again, use ordinary scheduled
visits within the new request or report it unconfirmed. Never promise
a further automatic pass on already covered work.

1. **Acquire.** Advance the file parse, indexes, both sweeps and ranking
   under the existing limits. Before optional read-ahead, reserve what
   the next step requires. On a cut keep typed partial decisions and
   the first unpaid input. Restore only needed history/lookahead into
   the bounded buffer. Check any partial candidate against current
   input before extending it. No mixed-pass raw word. Charge comparisons
   and every read. A new decode, even for an already admitted identity,
   always pays its window decode and entry charges. Only the retained
   cardinality charge may deduplicate.
2. **Validate.** On receipt replay or use of unconfirmed work, run the
   original derivation again with current eligible extent, dependencies,
   triple and name classification. Pay every actual decode. Commit
   each completed validation as private typed evidence for this request
   and image only. A successful check survives the next cut as work
   done, never as independent permission to publish. Do not start the
   validation queue again at A when B is first unpaid. Keep completed
   and unvalidated ranges distinct. A change discards affected decisions.
3. **Publish.** Close the observation with fresh group, bindings,
   dependencies, generation and applicable image checks. For a carried
   positive validated in a **previous** window, first compare the
   current permitted support against that exact typed decision. Use
   the same field and resolution rules in comparison mode, including
   every relevant slot, anchor, exclusion, tail, triple and name.
   This mode can only confirm equality or refuse. It cannot emit, extend,
   rerank or decode a new row. For a carried decisive rejection of a
   plausible rival or a refuted tail also compare the permitted source
   field and require the same rejection. A new interpretation must go
   through normal validation. Pay physical reads and comparison work.
   Any novelty requires normal decode admission. Reuse an observation
   made in this final bracket, including its single name check. The
   closing maps comparison itself never rereads a name.

A publication check is indivisible **only for the dependencies of the
claim being issued**. Before starting it reserve a fresh bound for
required carried comparisons and the closing work from the
existing allowances. Include any closing maps, stamps, bindings,
collection, deadline and image checks. Use actual clipped lengths and
the existing maps bounds, never a speculative reservation of the entire
maps cap. Settle the actual work. If the observed view grows beyond
the reservation, refuse or yield at the real limit. A cut at closing
preserves the paid validation positions. Retry the final check in a
fresh bracket. Never carry half a closing verdict forward. A link can
close independently when only unrelated coverage is unresolved.

For example, with two rows A and B and links L and M, allow one table,
its entries and one interface per window, with room for comparison and
closing. Validate A and L, then B and M. Force a cut before closing.
In the next window compare A, B, L and M, then close. Admission counts
for these three validation windows are `(1,1), (1,1), (0,0)`. Reads
and comparison work in the third window are nonzero. A changed A while
B was pending prevents that publication. No fresh authority follows from
a stale comparison. Exercise this with exact image continuity and with
the unconfirmed route separately.

If a fresh allocation cannot fit one necessary step or even a complete
final comparison for the claim, retain independent observations and
report the precise limit once for this request. A whole-set proof
requiring more I/O than one fresh window stays unconfirmed. Treat an
unkeyable cut ([key admission](../../../src/discovery/scan/cache.rs)
at 1442–1461), failed mandatory storage and impossible fresh grants
as distinct outcomes. End that scheduling obligation, keep the loss,
let the following small subject run and wait for changed inputs or an
explicit request. Late-window exhaustion alone is renewable. Never infer
impossibility from an expired deadline or the remainder of a spent pass.
If the same closing work hits repeated short supplies or deadlines
without advancing, file that actual stop. Do not earn another automatic
pass for the same ground. No claim of convergence under endless churn.

Limit even a cached prefix request at a known hole. Recheck a real
readable extension through its last eligible byte. The
[existing assertion](../../../src/discovery/scan/tests/resume_matrix.rs)
at 1035–1045 requires a request beyond the hole. Obtain the specific
ruling before changing it. Keep every result and refusal twin.

### Minimal state across passes

| State on entry | Allowed transition |
| --- | --- |
| New request or changed key | Begin a fresh scan. Reuse matching immutable file facts only. |
| Partial, unconfirmed | Check generation and layout, reprove carried dependencies and resume at the first unpaid step. A stop here preserves the obligation. |
| Confirmed partial | Continue the same examination. Revalidate positive evidence before use. An unresolved interval remains a gap even if unrelated work finishes. |
| Completed receipt | Replay within the original request or begin a fresh examination on a new request. An explicit rescan cannot take the replay shortcut. |
| Lost pinned subject, replaced file or changed proof | Retire the affected state, including pending links and any completion claim. Keep the corresponding loss until the observer resolves that subject. |

The observer supplies the request identity and distinguishes continuation,
confirmation and fresh work. Carry the cause with the cursor until the
corresponding check succeeds. A permanent unknown in the same file
layout should not consume each new pass by restarting from byte zero.
Wait for changed evidence or a deliberate new scan under the existing
retry policy.

## Failure semantics

Return one typed assessment with an attempt state, progress, observed
rows, dependencies, a set of bounded causes and validation status.
`Complete` requires all required extents accounted for, all occurrences
and both sweeps finished, all links settled, no truncating cause, no
outstanding confirmation and a successful bracket. Derive the existing
`table_decode_attempted`, `tables_decode_stopped` and
`tables_scan_finished` fields at the observer seam. The first records
a real attempt, the second is the decode stop **before** withholding,
and the third is affirmative evidence. A withheld result can have both
stop and finished clear.

| Condition | Required internal outcome and visible consequence |
| --- | --- |
| Out of scope, metadata only, synthesized or module-only | Unattempted. No invented scan or absence. An open, access, unsupported ABI, pin or identity failure keeps its existing separate refusal. |
| Valid no-claim or code-only scope, or all data examined, no table | After any required confirmation, verified absence within the scan's scope. Use the existing no-table row where applicable. A verified absent hint retains its distinct reason. |
| Required described range missing, unreadable potential data, unresolved executable evidence or conflicting claim | `MissingExtent`, `UnreadableCopy`, `LayoutUnknown` or `ConflictingClaim`. One subject-truncating gap per distinct loss. Keep independent validated rows. Attempted, stopped, unfinished for a started scan. No absence. |
| Actual shortfall after bounded progress, zero, I/O error, arithmetic error | `ShortRead`, `ReadUnavailable` or `RangeInvalid`. File the partial snapshot or range refusal. Never synthesize bytes. Only proven exit changes the zero-read diagnosis. A candidate at a true end still follows the prefix rules. |
| Work, I/O, deadline, clock, collection, per-object, table, entry, interface or retention limit | Reuse the specific budget, refused-file, progress or history gap. Respect scope of stop. A renewable cut yields. Terminal refusal stays named. No row duplication from both phases. |
| Bad format, header cap, flooded proof, witness unavailable | Preserve existing distinct refusals. Stable cap/flood refusals remain terminal and cacheable under their own key. They prove no absence. An unavailable witness can withhold finished evidence even when decode work itself has ended. |
| Held or confirmation owed, no decode stop | Keep the appropriate unfinished state and retry. Preserve the existing one-shot held behavior. Never mislabel a withheld result as an I/O failure. |
| Inconclusive replay, stale mapping, changed target, lost generation or failed closing maps | `ReplayUnproven`, `MappingChanged`, `TargetChanged`, `GenerationChanged` or `ClosingUnavailable` respectively. Invalidate proved stale state. Preserve inconclusive work only for reproof. Withhold unvalidated absence. |
| Proved interface with split name, null name or unmatched triple | Preserve the bounded name class on a linked row. An unmatched triple after a complete lookup is a negative candidate. A lost read of the triple itself is a coverage gap. |
| No common placement for a plausible crossing, or unknown required exclusion | `PlacementUnproven` or `ExclusionUnproven`. Stop that proof, withhold completion, retain independent pieces and mark the loss. |
| Cannot retain, renew or promote the selected file | File the actual descriptor reserve or handle-budget wait, or the specific failed identity/pin cause. Retain no unauthorized continuation. One-shot loss is terminal. |
| Missing held proof, skipped required binding, mixed originals | Preserve the appropriate identity or `original_file_unproven` refusal. Unresolved copies cannot contribute. An unavailable identity is never an empty inventory. |
| Failed permitted name read | `NameReadFailed(Zero or Io)`, observed unreadable name, no exact authority, truncating loss. An allowance cut keeps its own reason and pending step. A proved bounded end has no such debt. |
| Uncheckable negative, missing cross-pass image proof or unstoreable continuation | `DependencyUnconfirmed`, `ImageUnconfirmed` or the specific key, history or resource refusal. Withhold affected conclusions. End a non-resumable obligation explicitly. |
| Revoked static basis or failed replacement | Count-only or retire as appropriate. Never treat a pending or failed installation as a successful downgrade. Use the existing attachment failure and fail-closed session path. |

### Separate the current layout from history

The [replay check](../../../src/discovery/scan/cache.rs) at 1173–1182
can clear `extension_impossible`. [Equality](../../../src/discovery/scan.rs)
at 586–617 ignores it and [union](../../../src/discovery/engine/carried.rs)
at 239–263 can OR it back. Preserve that historical observation for the
same row. Keep it inaccessible to the current layout predicate.

A checked row carries the actual version, width, walk, extent, ordered
derivation and **current** layout verdict. A 3.x 68-slot exception needs
full readable extent and a still-refuting first structural failure in
68–91. Its supporting resolution belongs to this decision. An executable
anonymous target at 68 can leave all 68 slots unchanged and remove
that proof. A freshly verified association to this row still identifies
the table. It supplies no missing layout proof. Unknown or invalidated
support never inherits a positive verdict, even at the same address.

Use one current-row accessor for the shared layout core, all admission
legs, [legacy prefix promotion](../../../src/discovery/scan/witness.rs)
at 178–204 and [published walk](../../../src/discovery/scan/decode.rs)
at 327–342, including plan entries and initial inventory. A getter-free
unlinked corroborated prefix stays `known_prefix` after refutation is
lost. Keep an independent live or manifest source within its own
contract. At [carrier coverage](../../../src/discovery/engine/views.rs)
at 3159–3181 compare retained history as history and independently
require valid equivalent support for each still-current claim being
replaced. An old bit cannot justify dropping the only current support.
Moving an index or copying a table shell must preserve this separation.

### From observation to installed policy

Maintain an internal `ScanAssessment` with per-occurrence observations
and their origin, independently closed links, optional closed set,
and unresolved evidence. The exported booleans are **projections**.
They cannot be inverted into proofs. Use the following inputs to the
existing [lowering policy](../../../src/plan/build_lower.rs) at 408–449.
Preserve all other conjuncts, including opt-in, attestation, physical
identity, ownership, ambiguity, walk, export and forwarding rules.

| Evidence | Allowed use |
| --- | --- |
| `CheckedRow(subject, occurrence, decision)` | Source of the current walk, core shape and tail proof. Needed by every scan-based layout decision, including use of a link. No association or set claim by itself. |
| `CheckedSet(subject, request, rows)` | Needed for sole-complete and static getter-export legs. Includes exclusions of rivals and competing interface claims, every occurrence, applicable confirmation and a successful close. No completion based on a hypothetical finished scan. |
| `CheckedLink(subject, row, triple, name, target)` | Only the actual verified association may enter the interface leg. Require the exact name, flags, final table and its own complete supporting closure. Unrelated loss stays visible and need not defeat this proof. A rival that can displace the row or alter the publication claim is related. A stale retained association or a never-closed bracket grants nothing. |
| `MetadataCarry(previous_basis, slot)` | A permission to preserve an existing descriptor **only** on an identified metadata-only restoration of that basis, without new adverse evidence. No fresh grant. Require current custody, same source and table evidence, target, owner, raw rebuilt slot names before restoration, unambiguous eligibility and the existing per-slot checks. No value on first sight, deep interruption, stale fallback, changed dependency, adverse copy debt, replacement or retirement. |
| `ObservedOnly` | Count or report when otherwise eligible. No static semantics. Manifest and independently verified live-return claims keep their own rules. A scan failure can neither supply nor substitute for them. |

Mint the metadata permission at the actual restore operation. A synthetic
or partially populated record cannot imply it by omission. Never set
finished to true to ask what a scan *would* have proved. Factor structural
eligibility from the proof required to exercise it.

* Match exact surviving occurrences by the history rule above before
  reconciling changes. Attach only current checked evidence. Require
  a checked disappearance or lifecycle retirement of the old occurrence
  before treating another address as a remap. A full closed comparison
  may prove the old mapping gone. Order, omission on a partial pass,
  equal file offsets, bytes or row count cannot. Keep both simultaneous copies, each with its own
  associations and layout. Unknown retirement keeps distinct observations
  with affected grants withheld. Revoke a retired row, coalesce its
  unlinked history and admit only current evidence at the new address.
  Use this rule in [carried merge](../../../src/discovery/engine/carried.rs)
  at 207–263, 326–346 and 831–840, inventory refresh and committed
  lowering. Reindex links by their actual referent after final order.
  Linkage of A provides no basis for B. A common physical target can
  still have a valid contribution from A under the existing name and
  ownership rules. Track the contributor and remove that basis when
  A retires. Do not copy it to B or count the target twice.
* Within one view keep checked evidence together through live additions,
  metadata shells, broad-pool amendments, truncation and retirement.
  Across views compare normalized claims under the existing ASLR and
  publication rules. A complete agreeing view may supply its **own**
  set proof. Never OR its flag onto a different row in
  [inventory reduction](../../../src/discovery/inventory_coordinator/semantics.rs)
  at 637–705. Keep link differences by view. Conflicting claims, opaque
  rivals and adverse debt prevent the affected aggregate proof. A
  benign agreeing unfinished view supplies no proof of its own.
  Disagreement stays sticky through later agreement in that reduction.
* Pass the typed basis through [merge](../../../src/plan/merge.rs) and
  [exact extension](../../../src/plan/plan_extend.rs), including
  compaction, pin migration, retirement and index reuse. Intersect
  carry permissions over all contributing scan claims. Never let a weak
  claim borrow a stronger one's token. When the last valid basis falls,
  clear authorization, standard-layout membership and carry. Replace
  an active semantic descriptor with count-only index zero or retire its
  target. Preserve the existing count-only manifest optimization only
  for two genuinely count-only forms. Keep policy freeze on later
  rebuilds. Restoration needs fresh proof and a policy-permitted
  installation.

### Settle the original registration before reuse

A plan delta is intent. The observer closes admission for an invalid
basis **before** mutation or any early return. Serialize that decision
with the session's acceptance of evidence. Compare the actual owner,
pin, slot incarnation, entry and return registrations, descriptor and
proof generation through [apply](../../../src/discovery/engine/records.rs)
at 805–919, 956–1032, 1036–1084 and 1357–1517. Keep retired ownership
separate from any proposed replacement. Resolve partial batches per
registration, including links left by a failed new entry.

| Outcome | Admission and ownership |
| --- | --- |
| Original detached and consumers synchronized | Confirm both link states and retire the original. Require an inactive slot until checked installation. A successful count-only replacement has descriptor zero and no standard basis. Finalize only after the generation postcheck. |
| Pending original, failed or uncertain detach, or refusal before safe removal | Retain the original ticket, pins and cleanup responsibility. An inactive plan bit or an error return cannot certify physical removal. If deactivation and synchronization cannot be established immediately, fail the capture closed, report the existing detach/coverage loss and invoke session shutdown. No further acceptance, reattach, recycling or implicit recovery while unresolved. |
| Early refusal at [replacement](../../../src/attach/links.rs) 555–563, failed switch clear, attach error, partial pair or generation loss before/after mutation | Prove absence of the old and any stray new links, synchronize and leave the refused slot inactive with the corresponding loss. If uncertain, take the same stop. Never fall back to the original descriptor. |

Keep already attributable history. During withdrawal block new semantic
consumption, including buffered and in-flight evidence that cannot be
separated from the retiring registration. Account for ambiguity as
loss. Where the existing wire or consumer cannot isolate generations,
stop the session and refuse ambiguous output. A userspace fence does
not disable a kernel link. Require actual quiescence or a terminal
stop with resource cleanup. This stop rule concerns lost semantic
support. Ordinary pending retirement with no lost permission keeps
its own protocol. A requested count-only change, timeout or deferred
ticket cannot prove quiescence. After a confirmed clean
withdrawal, recovery needs current proof, current pins, a fresh checked
installation and the existing freeze rules. A stopped session stays
stopped.

### From proof to the operator

Keep one producer and restore of the attempt bit. A typed cause owns
the decision. Retain the gap's private subject, view and class through
retry, merge and deduplication. Retire only that subject's debt after
a matching, checked replacement or retirement.
An unhinted getter may suppress its benign absence message. It cannot
suppress a coverage failure or make fresh and replay verdicts differ.
Keep the [empty-table backstop](../../../src/discovery/engine/scan_orch.rs)
at 13–47 and 613–644 for a real attempted, unstopped, empty module with
exports, including held/debt cases. A backstop row describes an unavailable
table. Its text never grants verified absence. A stopped decode keeps its
own loss. Preserve separate retry allowances and suppress the old absence
only when the matching retry is actually owed.

Map causes once to the current [finite vocabulary](../../schema/observed-profile-v3.schema.json)
and [projection](../../../src/render/verdict.rs). The unavailable-table
pair remains `discovery subject` / `function table unavailable in file-backed data`.
A new unresolved coverage cause maps to `discovery subject` /
`discovery unavailable` and contributes to `PARTIAL`. Keep more specific
existing budget, lifecycle and identity reasons. Distinct losses can
project to identical pairs. No dynamic subject, label or reason substring
may select a proof. Keep human-facing detail in the already permitted
diagnostic surfaces. Update the mirrored record catalogue with its source.
Do not globally switch on the [beside-built records](../../../src/records/mod.rs).

Keep a bounded set of causes per subject. Repeated failures of the same
kind need one row and a checked count. Different causes keep their own
identity, even if redaction gives them the same visible text. Charge
retention of this evidence. On overflow keep the existing loss-of-history
indicator and withhold authority. Do not build an error string per piece.
An optional cache insert that fails **after** successful consumption
costs a future miss only. Losing a required continuation is different.

## Cost and progress budget

These are proposed bounds. Measurements remain pending. Let `M` be mappings of one
selected process, `m` those of one admitted object, `H` bounded ELF
header entries, `S` normalized file intervals, `K` actual mapping
intersections and `B` eligible readable bytes **counted at each address**.
Let `N` be aligned words, `V` nonzero potential anchor words, `E`
the input export facts, `Q` candidate slots, anchor and dependency
visits, and `T` admitted rows and outstanding link hints. Count path
and parsed name bytes separately. Let `U` count actual placement seeds,
piece checks and competing translations, `C` stored cursors and `G`
selected groups per pass. These are output-sensitive costs.

| Work | Required bound and charge |
| --- | --- |
| Select | Parse and index the opening and closing maps once each per view, `O(M log M)` or better plus path bytes. Use the existing group and target index. No per-section process walk. No target reads for unrelated processes or unselected objects. |
| Classify | Once per distinct admitted held-file stamp and geometry while cached, `O(H log H)` time, `O(H)` endpoints. Sweep ordered events with active counts. Read no section payload to classify it. Cache hits check stamps and pay for lookup and use. Charge refusals and fallback work too. |
| Project | Merge file coverage with a sorted mapping sweep. In address order seek the first matching interval per mapping, then iterate overlaps lazily. `O(m log(m+1) + S + m log(S+1) + K + U log(H+2))` including whole-span tests. A disjoint mapping costs a lookup. Real duplicates can make `K` large. Never allocate a Cartesian product. |
| Decode | Index anchors by sorted offsets in `O(E log(E+1))` time and `O(E)` space. Stream both sweeps with `O(N + V log(E+2) + (N+V+Q) log(M+2) + (N+Q) log(T+2))` work. Count actual anchor hits, slot probes, dependencies and overlap visits in `Q`, even failed matches. Charge path comparisons and copying separately. No export-by-mapping expansion or table-by-word walk. |
| Retain | One active read buffer, file facts, mapping/anchor indexes, cursor positions, charged rows, hints and dependencies. No per-byte ledger or full image per copy. Count these fields in file-fact and cursor size before insertion, including retained paths and private names. Budget temporary indexes and teardown too. |

Account for live, pending and retiring handles at the same owner.
For `R` occupied rows, indexed reserve, generation and ownership
lookups cost `O(log(R+2))` each plus key comparison. Charge actual
prune visits too. A full table can cost an `O(R)` pass. Share a
completed reap across refusals until liveness changes or stop that
admission batch at its named bound. Never run a full-table scan per
mapping. Charge continuation state, proof references, reverse support
indexes and revocation work to existing storage and work owners.
Invalidate by owner before deferred cleanup. A cleanup stop cannot
delay the fence. No additional event-path lookup or retained payload.

For scheduling, replace [group scans of the cursor store](../../../src/discovery/scan_pass.rs)
at 1831–1874 with a single charged reduction to the oldest unfinished
sequence per view and object, including the PID minimum. Snapshot
ordering once per pass. Key it by the same view/generation and object
as the actual work. Index pending writes by full subject too. A
completed cursor is visited at most once in this reduction. Look up
each group once before stable ordering. Charge construction, updates
and eviction. If cut, resume ordered construction using the pinned
store version or maintain the same reduction incrementally on updates.
Never restart the whole store for every group or sort comparison.
Budget `O((C+G) log(C+G+2))` work plus charged store changes and `O(C+G)`
space. No per-pass index may evict unresolved work silently. Keep
oldest unfinished scheduling and dead-then-oldest-completed reclamation.

For example, 1,000 selected views with 100 groups each and 8,192
completed cursors can cost 819,200,000 cursor visits before sorting.
The new model visits at most 8,192 for this reduction plus 100,000
group lookups. Count scheduling visits separately from matching,
generation checks and eviction. This is a cost model. Measure both counts.

This bounds the **new scanner**. The pre-existing duplicate-load count in
`bracket.rs:110–129` includes nested executable-map walks. Do not call it
per span or cite a linear whole-process bound while it remains. For the
two callers at `bracket.rs:1368` and
[attribution](../../../src/discovery/sweep_attribution.rs) at 995, put
one charged sorted endpoint sweep in `discovery::load_count`. Order
events over executable file intervals with end before
start at ties. Track counts per active mapping start and take the peak
number of distinct starts, with the current minimum of one. Require
`O(m log(m+1))` work and `O(m)` space. Pin identical multiplicity and
ambiguity results, including data-only, adjacent, duplicate and nested
coverage. Keep the count separate from the occurrence index. A stop
cannot turn an unknown count into one load.

* A full uninterrupted bulk pass reads at most `B` data bytes with one
  visit per occurrence. For pieces of lengths `b_i`, healthy bulk calls cost
  `sum(ceil(b_i / usable_buffer))` plus boundary handling. Record the
  actual bytes and calls for reproof, short reads, interrupted attempts,
  optional interface replay, link and name reads **in addition**. A
  fallback interface sweep can cost another `B`. No second bulk read
  just for X. Overlap retained in scratch is free of new I/O. Every
  physical re-read is charged. Repeated identity keys save only the
  existing cardinality charge.
* Preserve [acquisition](../../../src/discovery/scan/acquire.rs) lines
  7–13 and 663–743, [limits](../../../src/discovery/scan.rs) at 338–355,
  [budget](../../../src/discovery/scan/budget.rs) at 14–80 and 424–465,
  and [decoder bounds](../../../src/discovery/scan/decode.rs) at 7–28.
  Implemented defaults include a 1 MiB read chunk, 64 MiB maps cap,
  256 MiB per object operation, 512 MiB Detailed I/O, 64 MiB Inventory
  window and 16 Mi work units. The Detailed policy caps candidates
  at 512, entries at 512 × 104 and interfaces at 512.
  [Inventory admission](../../../src/discovery/scan/budget.rs) at
  554–614 and 1307–1346 uses its own window and retained-key checks.
  Never impose the Detailed candidate cap across Inventory windows.
  Use the active limits, including reduced test grants.
  Keep [ELF limits](../../../crates/manifest/src/elf.rs) at 53–59 and
  127, [cache limits](../../../src/discovery/scan/cache.rs) at 928–932
  and the 8,192-cursor cap in `scan_pass.rs:92–99`. None is a target
  allocation. The [default Detailed build](../../../Cargo.toml) uses
  2,112 probe slots. Its narrow 512-slot profile and the scan's
  512-candidate limit are separate controls.

### One charge ledger

Use the [pass owner](../../../src/discovery/scan_pass.rs) at 2103–2115,
2314–2355, 2456–2478 and 2746–2768. Account for the following separately.

| Action | Work and collection | I/O and other state |
| --- | --- | --- |
| Compute `w` units | One `charge_work(w)` and its collection checkpoint `w`. Any inner stride or credit spends that same allowance. | Includes parse, hashing under its proof meter, planning, comparison and failed attempts. Account only once for a given step. |
| Check a nonempty data request | Check stop, deadline, purpose, binding and range first. One `allowed_io(op, want)` includes one independent collection unit. Clip by piece, operation and window. | A zero allowance issues no call. Keep its actual stop scope. Do not query the charged allowance again just to size a buffer. |
| Issue a call | Replay, final comparison and deferred triple calls pay the existing replay work unit via `spend(1)`, including its collection leg. For bulk, snapshot and ordinary names the allowance check supplies call admission. A metadata syscall uses its existing dedicated admission. | Lend one non-reusable call credit from that admission. [Credit::io](../../../crates/shared/scopekit-credit/src/credit.rs) at 184–193 consumes it locally. No second work or collection debit for the permit. Recheck stop at the actual call. A retry is a new attempt. |
| Settle `n` returned bytes | Bulk and ELF file content use `record_window_io(n)` with a zero-unit collection poll. Names, sparse and streaming deferred reads, exact replay and final comparison use `record_io(n)` with `ceil(n/32)` collection units per return. | Add `n` once to operation, window and capture totals, including a positive short before stop. Preserve the progress callback. Zero or error moves zero bytes. Settle even if a collection stop occurs on return. Do not undo prior charges. |
| Admit decoded results | Per-window table, entry and interface counts pay on every actual decode. Distinct retained identities consume separate capacity. | A pure typed equality check consumes work, permits and bytes, never a new decode. Refusal cannot leak a new row. |

With no extra computation, a 17-byte short deferred return costs one
allowance unit, one work unit with its collection unit, one permit spent
from that work, one moved-byte collection unit and 17 bytes. The three
collection units include the work unit. A 17-byte snapshot return costs
one allowance unit, its permit, the zero poll and 17 bytes, with zero
decoder work. These examples assume a live collection hook and an active
Inventory window. Test refusal at every boundary, including the hook
stopping on settlement. A stopped hook may suppress later callbacks,
never the byte debit. Keep one operation counter across all source pieces
and copies. Never renew a pass by changing permission, arm or purpose.

* Pre-debit enumeration, comparisons, splitting, zero runs, indexing,
  candidates, rechecks, pending-link walks, cache maintenance and
  retirement. Stop within the shared [64-unit stride](../../../crates/shared/scopekit-credit/src/stride.rs)
  and before every I/O. Use interruptible index construction. A library
  sort of an unbounded collection is not a step. Keep the existing
  deadline checks as well. Limit read-ahead to paid, usable work plus
  the decision margins. Park inside planning, a dense candidate, linking
  or reproof when needed. Never repeatedly pay an entire prefix just to
  reach the next item.
* On a busy host sum over **selected** views. Reuse file facts across
  processes, never their private words. For example, 1,000 selected
  views with 2,000 mappings each supply four million input rows across
  two complete snapshots, before indexing, proofs or retries. A single
  shared object can save 999 parses on cache hits. Each view still needs
  its own occurrence checks. Spread work over existing passes.
  Test progress for a small provider behind
  a large one. Compare CPU, peak retained bytes, actual read bytes and
  calls, per-pass latency, stop latency and time to first useful result
  against the same-build-policy x86 baseline. Require equivalent
  unaffected output and no unexplained regression. Report extra reads
  against the newly covered bytes. A faster run that dropped work fails.
* Keep the crate checkpoint's interleaved comparison against v0.8.0.
  For this feature also compare with the accepted neutral checkpoint.
  On equivalent work apply the existing median tolerance for per-call
  overhead, observer CPU and resident memory, the larger of 3% or the
  baseline's min-to-max spread. Keep exact rates exact. Measure any
  intentional extra work separately, including stops, without changing
  those limits. No production cap, timeout, size row or stride increases.

## Privacy and ARM64 option C

[Allowlist v1](../../privacy/allowlist-v1.md) stays byte-identical.
Preserve [v2](../../privacy/allowlist-v2.md) and the approved
[v3 object rules](../../privacy/allowlist-v3.md) as well. Limit reads
to the existing admitted objects and purposes, including the precise
executable-data extension above. No general byte scan, instruction
search, arbitrary strings, new capture fields or public target addresses.
Discard transient words and unused bytes. Keep private name handling and
the existing inspect/offline exception. Retain the [v3](../../privacy/allowlist-v3.md)
publication and sole-table gates at 148–198. Observation alone grants
no semantic capture. No payload, PIN or key-material decoder. Keep
helper loading isolated. No raw target data in diagnostics or cache keys beyond
the existing permitted private evidence.

Port selected, reviewed pieces of the earlier ARM64 work after the common
scanner is established. Use one validated target descriptor at admission.

| Native observer | Admitted target | Shared decoder input |
| --- | --- | --- |
| x86-64 | Little-endian ELF64 x86-64, or supported ELF32 i386 compat | LP64 or Linux ILP32 respectively |
| AArch64 | Little-endian ELF64 AArch64 | LP64 |
| Either | Foreign machine/class pair, unsupported compat, unknown byte order or unsupported geometry | Typed refusal before a word read |

Use the same admission result in direct, lower, cached, exact
acquired, launch (including over-cap and growing files) and loader
routes. Keep helper admission native. Query the running page size
before fork, validate it and pass it to the common loader layout, pinning and
calibration paths. [Linux arm64 configuration](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm64/Kconfig)
permits 4, 16 and 64 KiB pages. The [current 4096-byte assumption](../../../crates/manifest/src/loader_view.rs)
at 151–168 must have a single replacement. Distinguish page size, ELF
alignment and target word width. Native support claims require tests on
the actual page size.

### Named result access

Keep target-specific register access at fixed leaves in each licensed
build. Generic indices end at 6. Enforce the function, descriptor,
action, guard and exact row shape in both publication and entry. Exercise
Detailed and Journal separately. Numbers below count **argument 7
source fetches**, including a fetch whose result is later discarded.
The result cell read on return has its own guards.

| Admitted action and result indices | FULL | P0 (`stub-object-attributes`) |
| --- | --- | --- |
| `C_GenerateKeyPair`, public 6 and private 7 | One for the private result | One for the private result |
| `C_UnwrapKey`, 7 only | One | One |
| `C_EncapsulateKey`, 7 only, positively non-null output | One | Zero KEM input and result acquisitions |
| `C_EncapsulateKey` query, null or unknown output | Zero. The admitted KEM input at 2 remains distinct. | Zero KEM input and result acquisitions |
| `C_DecapsulateKey`, 7 only | One | Zero KEM input and result acquisitions |
| All other actions, generic 7, unmarked, count-only, disabled, missing custody, invalid descriptor or rejected ABI | Zero | Zero |

No fetch of indices 8 or 9. Preserve separately authorized S1 accounting.
KEM rows have no template authorization. Validate the exact input,
result, template and find fields. Keep the dedicated result accessor
**inside** the final allowed branch. Disallow evaluating a register as
an eager helper argument. Exercise a non-KEM call such as `C_DestroyObject`,
each malformed row field and the FULL query with identical final output
but an early read. Compare ordered reader traces, actual compiled paths
and native effects. A bad result-cell span discovered *after* acquisition
prevents an unsafe cell read. It does not erase the source fetch.

This matrix follows [v3](../../privacy/allowlist-v3.md) at 226–240,
357–361 and 1279–1284 and the [KEM adapter](../../../crates/ebpf-common/src/object_flow.rs)
at 537–657. Keep the checked LP64 x86 entry SP+16 and ia32 SP+32
sources. The [Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/2025Q1/aapcs64/aapcs64.rst)
places that argument in X7 for these signatures. Obtain the explicit v3
source ruling before enabling any ARM X7 read. No general index 7 reader.

### Installation, return and qualification

For the ARM iterator derive stride from two validated runtime pages.
One checked reservation carries base, length, page geometry and slot
**capacity**. Require exact active length `capacity × stride`, aligned
base, non-wrapping end, valid slot range and matching held arena.
Track occupancy separately, including holes. Use capacity for config,
calibration, initial binding, member retarget and reset, record limits
and kernel bounds. Verify actual installed slots separately before
attributing any record. Zero/disabled has its own shape. Failed page
lookup refuses. Preserve x86 stride and its roomy contract.

Require the actual owned probe installation and a known joined call
before testing detach. Check the full native instruction against the
original and armed states for that endpoint. A surviving owned link
must fail the detach test. A failed, short or ambiguous check is unknown.
The [Linux 6.12 ARM trampoline](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm64/kernel/probes/uprobes.c)
and [x86 syscall table](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/x86/entry/syscalls/syscall_64.tbl)
require different diagnostics. A successful child exit cannot establish
a syscall exemption. Leave ARM terminal drain unproven. Neither a
scanner positive nor a clean return count clears discovery loss.

Prepare target-aware compilation, actual Aya load membership, verifier
statistics and refusal controls before enabling ARM. Require native
default-link and separate-code providers, enabled helper success and a
separate confinement refusal. Qualify only measured page sizes. Keep
the strict x86 getter failure open pending a decisive paired result.

## Test plan and acceptance

Keep the [baseline oracles](../../../src/discovery/scan/tests/data_windows.rs)
unchanged. They use scripted maps and a fixture byte file. They prove
neither native loader behavior nor privileged attachment.

| Exact test leaf | Baseline cases | Required outcome |
| --- | ---: | --- |
| `table_at_every_readable_word_boundary` | 1,324 red | All interior word splits, two widths and two load layouts. Exact version, full walk, start, file offset and every ordinal/target. |
| `interface_at_every_readable_word_boundary` | 16 red | Both cuts, both widths and both layouts, flags 0 and 1, exactly one correct link. |
| `described_data_in_executable_views` | 6 red | Ordinary RX, packed normal and packed RX all yield the original rows. |
| `mixed_permissions_and_distinct_copies` | 20 red | Either permission direction, split row kinds, duplicates and the unreadable twin retain the correct address and coverage. |
| `unreadable_copy_keeps_the_good_view_and_marks_the_scan_incomplete` | 4 red | Good table and interface, finished false, stopped true, one subject-truncating skip. |
| `readable_controls_and_bounded_names`, `complete_tables_at_either_edge`, `no_join_across_a_hole_nonreadable_page_or_another_provider` | 10 + 32 + 32 green | No false packed-read gap, no widened name, no lost edge row, no fabricated cross-gap row. |

Start by pinning the private diagnostic counter map and the exact
atomic operation in the [counter contract](../../../tests/bpf_counter_pins.toml).
Require the diagnostic object to add one on a successful map lookup,
and the default object to omit the map. Remove only the unreachable
direct-list null marker. The indirect null path remains diagnostic.
Keep compiled positive and unavailable-snapshot controls in a registered
feature build. This changes neither provider reads nor public fields.

Add two controls outside the eight-leaf roster. Use scripted x86
machine and 4 KiB geometry for both widths, including on an ARM host.
Place independently valid extra records in proved code and trusted
padding, clear of ELF headers and the good row. Assert **both** no
source reads there and no extra row. Reclassify the same span as data
with valid matching section coverage and require its exact additional
row and link. Pair every no-join case with the otherwise identical
readable split. The inherited scanner must lose the positive.
A rejection alone cannot distinguish correct isolation from no join.

Add independent expected rows, read ranges and charges, alongside
partition equivalence. A roomy run alone can be wrong too.

| Family | Additional tests required before activation |
| --- | --- |
| Structure | One-byte allowance, short then error, retry, refused fallback, failed GOT name, same headers through every reader form. Multiple executable LOADs with one undescribed, valid plus poisoned neighbor, file/virtual disagreement, non-allocated overlap, data-only headers, empty, absent and extended section tables, partial intersections, GOT/header/anchor negatives, zero-fill on a file page versus anonymous tail, trusted code and padding. |
| Windows | Three or more pieces, every byte cut in a reader, unaligned outer edges, compatible reversed LOADs and incompatible copies, pairwise-only placement, disjoint addresses covering one claim, one-byte gap, unreadable interior, wrong owner with same path, end arithmetic and ia32 wrap. Split the raw anchor from its header and make a stronger overlapping candidate appear after a cut. |
| Copies | Equal offsets at two or more addresses, contained and partial aliases, reordered permissions, only one relocated, two differently relocated valid tables, unreadable alias before/after, code-only alias and unresolved extra LOAD. Verify exact reads per occurrence, row deduplication separately, and no sole-table authority from a sibling. |
| Time | Exhaust each charge just before, at and after its limit, including zero runs, sorting, rereads, two-row reproof, link fallback, cache insertion and closing. Test repeated small grants, terminal zero and one small provider behind many mappings. Compare split and roomy rows, final indexes and committed progress. |
| Evidence | Change only flags, name, table contents, dependency or one permission under the same file key. Test changed negative resolutions, same-path exec, unknown-major replay, a three-way overlap, unchanged maps plus an added table on explicit rescan, late targets and stale link removal. Cover held, first empty, stopped, unattempted, suppressed, merged, replaced and retired rows in both orders. Assert typed causes, installed descriptors and exact public projection. |
| Custody | Cut before header proof and after lower selection, exact and over-budget EOF, per-range selection, closing and replay under one query budget, trusted reservation and FD reserve independently, transfer, promotion, cancellation and release. |
| Policy | Keep the historical OR during same-address loss of refutation. Check link and no-link paths, public walk, carrier, two simultaneous addresses and true retirement on all three merge routes. Verify pending, failed, refused and generation-lost mutations at the actual session boundary. |
| Native | Cross the structural matrix with accepted ABI inputs and rejected foreign twins. Run the unchanged x86-64 and ia32 gates and native ARM CI, verifier, privacy, getter, lifecycle, identity, default-link provider and real known-call cells. Check both builds against the fetch matrix, every reservation writer, detach, measurement prerequisites and exact membership. A skip proves no positive. |

Leave local names, interval container choice and measured inlining to the
implementer within these bounds. Keep independent tests at each owner
boundary. Changes to classification scope, public vocabulary, assertion
contracts or authority require explicit review before activation.
