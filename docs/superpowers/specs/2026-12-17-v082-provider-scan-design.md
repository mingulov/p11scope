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
| Join split tables | Joining just two buffers still loses a later ordinal anchor, an overlap at a budget cut or a dependency crossing the next mapping. Joining by file offsets can assemble a table that never existed. Re-reading every prefix can spend the whole pass. | **Keep the result, replace the fix.** Give every aligned start one logical window over adjacent eligible addresses of the same subject. A real end can still support a legacy prefix. A buffer end cannot. Full late entries survive. |
| Join split interfaces | A second stitcher doubles the boundary rules. Zero filling a missing flags word invents a valid flag. The target can appear later, change on replay or be removed by overlap resolution. Reading through to the end of a name widens a different contract. | **Merge with the table rule.** Require three actual target words. Link by the current table address after reconciliation. Recheck deferred triples and preserve the name bound. An early interface can name a late table. |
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
  can resemble a table. Require every existing version, ordinal,
  executable-target and overlap check. Keep any result under the
  original scan authority. Splitting a mapping creates no new trust.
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
| `scopekit-elf::{loader_view,regions}` | One checked translation, load ranges, section and program claims, zero fill, code, exclusions and uncertainty. One normalization for all reader forms. | Bounded facts about the held object, independent of paths, process identity, PKCS#11 and current permissions. |
| `scopekit-procfs::maps`, heldfile and identity owners | Strict map parser/index, metered primitives, held descriptor, mapped identity, change stamp, process and mount proofs in their respective owners. | Use the accepted swap interfaces. Until later identity swaps the existing application proof is authoritative. Never manufacture a proof from a map key. |
| `p11scope_manifest::provider_scan` under `identify` | Select eligible process pieces from those facts, track each copy, own both sweeps, ordinal anchors, candidate precedence, exact extents, dependencies, deferred links, checkpoints and typed results. | Pure decisions over borrowed evidence and a bounded I/O adapter. No file opening, helper invocation, system call, PID lookup, clock or renderer. No serde on private scan state. |
| `scopekit-credit` | [Credit, permits, stride and metered collections](../../../crates/shared/scopekit-credit/src/lib.rs). | Supplies primitives. The [pass owner](../../../src/discovery/scan_pass.rs) still grants work, byte, retention, time and cardinality allowances and advances passes. |
| Observer | Select views, prove each admitted range, open and close the bracket, implement charged reads, store the opaque cursor, reconcile and publish. | The old scan module becomes an adapter. No second decoder, eligibility predicate, coverage accumulator or architecture switch there. The offline helper remains a separate consumer. |

### Data flow

```text
held ELF + validated page geometry  ->  RegionFacts
opening maps + proof for this view  ->  Subject
RegionFacts + Subject + Target      ->  Scan
Scan + admitted reads and work      ->  Pending(rows, faults, progress, dependencies)
closing maps + generation + Pending ->  Checked | Unconfirmed | Changed
observer policy + checked evidence  ->  retained state, plan, gaps
```

| Proposed operation | Contract |
| --- | --- |
| `RegionBuild::begin(headers, file_len, page)`, then `advance(headers, work) -> RegionStep` | Start from bounded parsed headers. Yield before unpaid work. The completed `RegionFacts` has sorted, half-open file intervals, virtual zero-fill information, local uncertainty and the existing anchor exclusions. Hard format/layout failures retain their typed refusal. |
| `Scan::begin(subject, facts, target, checkpoint) -> Result<Scan, Refusal>` | Borrows one admitted group, its complete map index and exact identity context. A checkpoint is opaque outside the scanner. Begin checks its version and provenance before use. Planning itself is stepped. |
| `Scan::advance(&mut access) -> Step` | Returns `More`, `Yield(cause, pending)` or `Done(pending)`. Only paid work can return `More`. `Access` exposes stop/admission, one bounded read, table/interface admission and retained-space reservation. Each read takes a scanner-issued range and purpose and a destination slice. The observer adapter checks the range, consumes one permit at the call and returns actual count or typed fault. It cannot broaden the range. |
| `Scan::close(pending, closing_view, access) -> Validation` | Checks the subject and recorded dependencies using the same plan. Requires the observer's closing generation verdict. Changes discard affected evidence. On a cut return an unconfirmed checkpoint with closing work owed. Only a checked result can mint a finished proof. |
| `Checkpoint::retained_bytes()`, `Checkpoint::progress()` | Supply charged size and the comparable layout, phase and first unpaid work to the existing store. No raw target window survives a pass. Resume through `begin` only. |

Use private constructors for checked pieces and proofs. A subject carries an
opaque view/generation token from the observer, namespace, held-file stamp,
mapped key and per-range proof. Validate the token again on closing. Pass
only the existing identity owner's verdicts across the boundary. Device
values in the descriptor and maps domains are never interchangeable.
The adapter supplies the existing export facts once. The shared decoder
uses `pkcs11-module` layouts and ordinals, returns typed rows and source
dependencies, and leaves application names, public paths and semantic
scoring to their current owners. Existing exact/live getter decoders may
call the common layout primitives. A live return has its own authority and
never becomes an implicit permission to scan surrounding bytes.

`Access` is the single cold-path seam to the existing memory reader and
budget. Use a fixed set of concrete PKCS#11 records. No shared crate
needs a provider trait. A manifest-only build can still parse manifests
without enabling `identify`. The observer adapter owns the credit and
its permits, so the manifest needs no new direct credit dependency.

## Eligibility and copy accounting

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
give file evidence only. Keep file offsets and virtual addresses separate through
normalization. A shared file page can appear in more than one LOAD.
When evidence disagrees at the same actual byte, uncertainty wins.
Use sorted endpoint counts and interval lookups in each domain, never
a section-by-LOAD product. Classify header fields only. An ELF layout
is evidence for the scope of a heuristic, never proof that the contents
are meaningful pointers.

### Project into one admitted view

First apply the current scope, hint, hook, exclusion, deleted-file,
copy-up and custody rules. A module-only or metadata-only route must never
start a new memory scan. Preserve [candidate grouping](../../../src/discovery/scan/bracket.rs)
at 60–110. A group is a lookup aid. Each source range must be attributable
to the same proven provider in that view before it contributes.

| File region and observed mapping | Decision |
| --- | --- |
| Described data in a file-backed LOAD, including a non-executable LOAD now mapped executable | Every readable occurrence participates, including R, RW, RX and RWX. A present unreadable occurrence is owed and fails closed, even when another address is readable. |
| Ordinary file-backed readable non-X mapping outside executable LOAD bytes | Preserve the existing data scan, including the zero-filled portion of the final file-backed page and ordinary data without section descriptions. Never replace process words with file bytes or zeros. Positive instructions and conflicts stay excluded. |
| Current X over an ordinary LOAD | Apply the same structural trust rule as for an executable LOAD. Only described data can add reads. Skip proved code and trusted fill. Undecidable parts keep a gap. Do not extend into rounded pages or infer data from `PF_W`. |
| Executable LOAD mapped without X | The same executable-load classification applies. Its readable data pays the obligation exactly once. Removing X does not turn its instructions into data. |
| Unreadable described portion, or an executable LOAD with unresolved claims | Record the affected gap, retain independent proved pieces. Neither a permission override nor a read through a non-readable mapping is allowed. |
| No relevant LOAD claim | No new X read. Preserve the ordinary mapping-only baseline for a valid header with no LOADs, including its empty-data control. A missing section table **on an executable LOAD** is a different case. |
| Loader hole, foreign or unproved object, anonymous continuation, instructions or trusted fill | End the run. Never fetch across the break. Exclusions themselves owe no fabricated object. An interrupted required claim or failed identity proof still owes its own gap. |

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

A run joins the next eligible piece **only** at the previous exclusive
end in the same subject. Preserve the translation of each piece. File
offsets can jump or reverse. They neither require nor allow a join.
Reject contradictory overlapping maps at the parser boundary. Overlapping
*claims* within one valid mapping simply partition its bytes. Stop at
any ineligible byte. This rule identifies possible objects. It makes no
claim about a shared relocation history.

## One window and two logical sweeps

Consider a seven-word excerpt. Letters are complete target words. A bar
is a protection or read boundary. Dots mark bytes outside the run.

```text
eligible memory       ... V a b | c d e f ...
actual addresses          consecutive
source offsets            left    right
table starting at V       use both translations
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
  Keep header exclusion and anchor-word
  exclusion independent, including when their file translations differ.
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
* A fragment with no more **eligible** bytes is a true end. A chunk edge,
  short supply, time slice or exhausted allowance is a pending decision.
  Distinguish the existing mislabelled 3.x, unknown-version and proven
  short-prefix rules from an unpaid tail. Never downgrade a previously
  full row on a short read. Preserve null slots, strict tail refutation,
  count-only evidence and the exact 67/68/92/104 catalogues.
* Reconcile candidates across the run, including overlaps straddling a
  cut. Preserve validated-before-anchor priority, greater usable extent
  and earlier address for ties. Keep the existing same-base extension
  behavior and index remap. A provisional prefix cannot eclipse the
  better full row on resume. Resolve each target using the complete map
  index. A function may validly point into a dependency. Record every
  source piece and every target used, including evidence for a tail
  decision. `file_offset` names the header word alone. It never licenses
  arithmetic across the seam.
* For each paid batch process table triggers before interface triggers
  over the same bytes. Advance two logical frontiers. Link the three
  actual words by exact table address in this subject, with the established
  first-duplicate rule. Index provisional links by source address and
  remap against final tables. An early triple with a possible later
  target owes a link check even in a single-pass scan. Keep only a
  bounded ordered set of **source addresses** for deferred checks.
  Once tables settle, re-read each owed triple through the same pieces,
  re-resolve and deduplicate, then retire it. A fully checked nonmatch
  adds no interface. A refused check is still owed.
* If the pending set cannot reserve retained bytes, save the earliest
  unresolved interface start and use a charged streaming interface
  pass from there after tables settle. Drop only the hints covered by
  that replay. This replaces repeated linear searches and keeps dense
  input bounded. Mark the phase once, with its own progress, so a full
  set cannot send the pass back to its beginning again. If even the
  checkpoint cannot be admitted, report the existing retention failure.
* Keep the current [name rule](../../../src/discovery/scan/decode.rs)
  at 1382–1415 and 1634–1674. Only for a linked triple, classify a null pointer
  or read a bounded name in an eligible readable, same-object, absolute-path
  mapping. Null costs no read. Stop at that first mapping, NUL or 64
  bytes, in calls of at most 32 bytes. Keep `unreadable` on a split name.
  A budget stop has its own effect on completion.

### Replay, closing and retirement

The scanner owns one resumable position per phase, expressed as a mapping
ordinal, position in its eligibility list and first undecided word or
substep. Save pending charges and completed decisions separately. A short
positive read advances by the returned length only. A recoverable cut
parks the first undecided start. Restore at most the needed history and
lookahead, re-read and charge it, never count the logical start twice.
No concatenation of bytes from different passes. Revalidate earlier
committed candidates before using them. If a candidate cannot fit even
as one minimum decision in a fresh grant, report the exact exhausted
resource and let later work proceed. Never spin on an inadequate grant.

1. Bind progress to pinned process generation including exec, view and
   mount namespace, held descriptor identity and stamp, mapping identity,
   target ABI, page geometry, relevant layout and dependency fingerprints.
   Include X, non-X and unreadable ranges, permissions, offsets and
   relevant path state. Compare actual records. A digest can accelerate a
   mismatch or report progress. It cannot prove identity. Retain the
   existing restrictions on [cursor key creation](../../../src/discovery/scan/cache.rs)
   at 1442–1460.
2. On resume, distinguish work staged before validation, validated partial
   work and completed work. Re-acquire dependencies for unvalidated rows.
   Recheck cached declared table extents, the actual triples, links and
   name decisions. Preserve the existing single admitted positioned call
   per replay read. A changed extent, target, flag or name invalidates the
   dependent result. Inconclusive reads keep the saved work unconfirmed.
   Re-read through a real eligible extension when one exists. Limit the
   physical request at a known hole even for a cached prefix. The
   [legacy replay test](../../../src/discovery/scan/tests/resume_matrix.rs)
   at 1035–1045 currently requires a request past that hole. Resolve that
   specific contract before switching reads.
3. Completeness belongs to a **scan episode**. It covers the observations
   made during that bounded traversal. Replaying a receipt for the same
   episode retains the original scope and rechecks positives. A new
   requested examination, including a rescan for missing tables or changed
   evidence, must sweep for additions and previously absent starts even
   with identical maps. A completed cursor alone cannot prove current
   absence or uniqueness. Mark a new examination explicitly at its
   scheduler entry. A budget continuation stays in the same examination.
   Metadata refresh and repeated rendering do not start a deep scan.
4. Keep first-empty confirmation, held-view release and
   `tables_reprove_below` debt. Track the reproof frontier separately
   so paid progress survives another cut. A changed table set reopens
   affected interface work. Compare the entire selected group on closing,
   including additions on **positive** scans, and all dependencies on
   both ordinary and replay paths. A changed generation, mapping, target
   or proof defeats a simultaneous stop. Invalidate the affected cursor.
   A resource-starved closing check may keep only the current explicitly
   allowed count-only rows with current generation proof. Never use
   those to infer absence, completeness or semantic authority.
5. The pass owner retains scheduling, oldest-unfinished fairness,
   generation retirement and existing cache admission. New layout,
   removal, replacement, exit and exec retire incompatible state.
   Keep the completed-first eviction policy. Never overwrite an
   unfinished cursor, confuse churn with progress or drop an unresolved
   gap because a cursor could not be stored. Update progress comparison,
   retained-byte accounting and stop attribution together.

The smallest restartable decoding step is one start with its required
source window. It needs at most one table extent in either direction
plus the charge for the next check. Carry a slot index and already
validated **typed** partial evidence for a dense candidate. Re-establish
the examined words and their targets under the replay rules before
continuing. Reserve the next step before optional read-ahead. If the
grant cannot cover even its necessary re-read, make one insufficient-grant
decision and yield to the next subject. Distinguish that condition from
normal exhaustion late in a pass. Never spend the next pass redoing a
paid sort or a growing prefix of positive rows.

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
| Described range missing, unreadable occurrence, unresolved executable evidence or conflicting claim | `MissingExtent`, `UnreadableCopy`, `LayoutUnknown` or `ConflictingClaim`. One subject-truncating gap per distinct loss. Keep independent validated rows. Attempted, stopped, unfinished for a started scan. No absence. |
| Actual shortfall after bounded progress, zero, I/O error, arithmetic error | `ShortRead`, `ReadUnavailable` or `RangeInvalid`. File the partial snapshot or range refusal. Never synthesize bytes. Only proven exit changes the zero-read diagnosis. A candidate at a true end still follows the prefix rules. |
| Work, I/O, deadline, clock, collection, per-object, table, entry, interface or retention limit | Reuse the specific budget, refused-file, progress or history gap. Respect scope of stop. A renewable cut yields. Terminal refusal stays named. No row duplication from both phases. |
| Bad format, header cap, flooded proof, witness unavailable | Preserve existing distinct refusals. Stable cap/flood refusals remain terminal and cacheable under their own key. They prove no absence. An unavailable witness can withhold finished evidence even when decode work itself has ended. |
| Held or confirmation owed, no decode stop | Keep the appropriate unfinished state and retry. Preserve the existing one-shot held behavior. Never mislabel a withheld result as an I/O failure. |
| Inconclusive replay, stale mapping, changed target, lost generation or failed closing maps | `ReplayUnproven`, `MappingChanged`, `TargetChanged`, `GenerationChanged` or `ClosingUnavailable` respectively. Invalidate proved stale state. Preserve inconclusive work only for reproof. Withhold unvalidated absence. |
| Proved interface with split name, null name or unmatched triple | Preserve the bounded name class on a linked row. An unmatched triple after a complete lookup is a negative candidate. A lost read of the triple itself is a coverage gap. |

### From proof to the operator

A typed cause owns the decision. Retain the gap's private subject, view
and class through retry, merge and deduplication. Retire only that
subject's debt after a matching, checked replacement or retirement.
An unhinted getter may suppress its benign absence message. It cannot
suppress a coverage failure or make fresh and replay verdicts differ.
Keep the [empty-table backstop](../../../src/discovery/engine/scan_orch.rs)
at 13–47 and 613–644 for a real attempted, unstopped, empty module with
exports, including held/debt cases. A backstop row describes an unavailable
table. Its text never grants verified absence. A stopped decode keeps its
own loss. Preserve separate retry allowances and suppress the old absence
only when the matching retry is actually owed.

Keep the one producer and restore of the attempt bit. A matching
metadata shell may carry history but cannot manufacture completion. A
pure live addition creates no new static proof. New static evidence,
disagreement, replacement and any unresolved copy withhold the affected
grant. An agreeing complete view may continue to supply its own inventory
evidence. It cannot clear a different view's loss or confer its proof on
that view. In [plan lowering](../../../src/plan/build_lower.rs)
at 408–425, both sole-table and typed getter-export grants require
finished evidence. Interface linkage has its own guard. Require the
actual revalidated link and preserve each leg's existing eligibility,
physical identity, manifest and attestation rules. Never use an unrelated
gap to invent or erase that link. Test both merge
orders, including the [inventory reduction](../../../src/discovery/inventory_coordinator/semantics.rs)
at 637–705 and [carried state](../../../src/discovery/engine/carried.rs)
at 146–173 and 326–338.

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
and parsed name bytes separately.

| Work | Required bound and charge |
| --- | --- |
| Select | Parse and index the opening and closing maps once each per view, `O(M log M)` or better plus path bytes. Use the existing group and target index. No per-section process walk. No target reads for unrelated processes or unselected objects. |
| Classify | Once per distinct admitted held-file stamp and geometry while cached, `O(H log H)` time, `O(H)` endpoints. Sweep ordered events with active counts. Read no section payload to classify it. Cache hits check stamps and pay for lookup and use. Charge refusals and fallback work too. |
| Project | Merge file coverage with a sorted mapping sweep. In address order seek the first matching interval per mapping, then iterate overlaps lazily. `O(m log(m+1) + S + m log(S+1) + K)`. A disjoint mapping costs a lookup. Real duplicates can make `K` large. Never allocate a Cartesian product. |
| Decode | Index anchors by sorted offsets in `O(E log(E+1))` time and `O(E)` space. Stream both sweeps with `O(N + V log(E+2) + (V+Q) log(M+2) + (N+Q) log(T+2))` work. Count actual anchor hits, slot probes, dependencies and overlap visits in `Q`, even failed matches. Charge path comparisons and copying separately. No export-by-mapping expansion or table-by-word walk. |
| Retain | One active read buffer, file facts, mapping/anchor indexes, cursor positions, charged rows, hints and dependencies. No per-byte ledger or full image per copy. Count these fields in file-fact and cursor size before insertion, including retained paths and private names. Budget temporary indexes and teardown too. |

This bounds the **new scanner**. The pre-existing duplicate-load count in
`bracket.rs:110–129` includes nested executable-map walks. Do not call it
per span or cite a linear whole-process bound while it remains. For the
two callers at `bracket.rs:1368` and
[attribution](../../../src/discovery/sweep_attribution.rs) at 995, share a
charged sorted endpoint sweep over executable file intervals, end before
start at ties. Track counts per active mapping start and take the peak
number of distinct starts, with the current minimum of one. Require
`O(m log(m+1))` work and `O(m)` space. Pin identical multiplicity and
ambiguity results, including data-only, adjacent, duplicate and nested
coverage. Keep the count separate from the occurrence index. A stop
cannot turn an unknown count into one load.

* A full uninterrupted scan reads `B` data bytes with one visit per
  occurrence. For pieces of lengths `b_i`, healthy bulk calls cost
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
* Before each call check stop, deadline, permit, object remainder,
  window and piece end. Bound even unsuccessful retries. Preserve the
  single per-open proof meter and both structural and hash debits on
  success and error. The pass adapter debits work **once**, then lends
  that amount as credit. No second allowance. A permit consumes one
  admitted call. Returned bulk bytes debit `record_window_io` without
  the collection conversion. Names and replay retain their `record_io`
  leg. Keep a single operation counter across all pieces, permissions and
  copies. No charge after refusal, apart from settling actual work.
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
  its own occurrence checks. Spread work over existing passes. Test progress for a small provider behind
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
the existing inspect/offline exception. Scan-only evidence cannot authorize
semantic capture. No payload, PIN or key-material decoder. Keep helper
loading isolated. No raw target data in diagnostics or cache keys beyond
the existing permitted private evidence.

Port selected, reviewed pieces of the earlier ARM64 work after the common
scanner is established. Use one validated target descriptor at admission.

| Native observer | Admitted target | Shared decoder input |
| --- | --- | --- |
| x86-64 | Little-endian ELF64 x86-64, or supported ELF32 i386 compat | LP64 or Linux ILP32 respectively |
| AArch64 | Little-endian ELF64 AArch64 | LP64 |
| Either | Foreign machine/class pair, unsupported compat, unknown byte order or unsupported geometry | Typed refusal before a word read |

Use the same admission result in direct, lower, cached, launch and loader
routes. Keep helper admission native. Query the running page size before
fork, validate it and pass it to the common loader layout, pinning and
calibration paths. [Linux arm64 configuration](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm64/Kconfig)
permits 4, 16 and 64 KiB pages. The [current 4096-byte assumption](../../../crates/manifest/src/loader_view.rs)
at 151–168 must have a single replacement. Distinguish page size, ELF
alignment and target word width. Native support claims require tests on
the actual page size.

Keep target-specific register access at fixed leaves in each licensed
build. Test the order of actual reader calls before values reach helpers.
Generic indices end at 6. Only the authorized `C_GenerateKeyPair`
private result, `C_UnwrapKey`, `C_EncapsulateKey` and `C_DecapsulateKey`
result cases may fetch index 7, after the full guard, including the
query decision. No fetch for count-only, stub, invalid, query or
unavailable cases. Never fetch 8 or
9. No ABI creates permission. The [v3 exception](../../privacy/allowlist-v3.md)
at 226–240 names x86 stack locations. Under the
[Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/2025Q1/aapcs64/aapcs64.rst)
the eighth integer or pointer argument for these signatures arrives
in X7. Require explicit review of that source before enabling those four
results. Preserve the field and operation limits. Require independent compiled
and native checks in addition to source tests.

For the ARM iterator every active reservation must prove the exact
checked length `slots × (2 × page_size)`, alignment, slot bounds, range
and the actual held mapping before publication. Test zero/disabled
separately. Preserve the existing x86 acceptance contract. Use an actual
joined return to test native readiness. The [Linux 6.12 ARM trampoline](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm64/kernel/probes/uprobes.c)
and [x86 syscall table](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/x86/entry/syscalls/syscall_64.tbl)
require different diagnostics. A successful child exit cannot establish
a syscall exemption. Leave ARM terminal drain unproven. Neither a scanner
positive nor a clean return count clears discovery loss.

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

Add independent expected rows, read ranges and charges, alongside
partition equivalence. A roomy run alone can be wrong too.

| Family | Additional tests required before activation |
| --- | --- |
| Structure | Same headers through every reader form. Multiple executable LOADs with one undescribed, valid plus poisoned neighbor, file/virtual disagreement, non-allocated overlap, data-only headers, empty, absent and extended section tables, partial intersections, GOT/header/anchor negatives, zero-fill on a file page versus anonymous tail, trusted code and padding. |
| Windows | Three or more pieces, every byte cut in a reader, unaligned outer edges, decreasing offsets, disjoint addresses covering one claim, one-byte gap, unreadable interior, wrong owner with same path, end arithmetic and ia32 wrap. Split the raw anchor from its header and make a stronger overlapping candidate appear after a cut. |
| Copies | Equal offsets at two or more addresses, contained and partial aliases, reordered permissions, only one relocated, two differently relocated valid tables, unreadable alias before/after, code-only alias and unresolved extra LOAD. Verify exact reads per occurrence, row deduplication separately, and no sole-table authority from a sibling. |
| Time | Exhaust each charge just before, at and after its limit, including zero runs, sorting, rereads, reproof, link fallback, cache insertion and closing. Test repeated small grants, terminal zero and one small provider behind many mappings. Compare split and roomy rows, final indexes and committed progress. |
| Evidence | Change only flags, name, table contents, dependency or one permission under the same file key. Test unchanged maps plus an added table on explicit rescan, late targets and stale link removal. Cover held, first empty, stopped, unattempted, suppressed, merged, replaced and retired rows in both orders. Assert typed causes before checking exact public projection. |
| Native | Cross the structural matrix with accepted ABI inputs and rejected foreign twins. Run the unchanged x86-64 and ia32 gates and native ARM CI, verifier, privacy, getter, lifecycle, identity, default-link provider and real known-call cells. Check setup and exact membership. A skip proves no positive. |

Leave local names, interval container choice and measured inlining to the
implementer within these bounds. Keep independent tests at each owner
boundary. Changes to classification scope, public vocabulary, assertion
contracts or authority require explicit review before activation.
