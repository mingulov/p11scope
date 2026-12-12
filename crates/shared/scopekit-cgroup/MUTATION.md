<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Mutation table: killed guards and checked survivor proofs

Each executed mutant was applied alone to the port, run against the
relevant test target(s), observed to fail exactly the predicted
test(s), and reverted (never committed); the tree was verified clean
(`git status`) and fully green after the sweep. Every killed guard
names its killing test; the two survivors are provably equivalent
(same observable behavior in every reachable state, with the proof in
the row — file, lines, and the invariant a reviewer can re-check).
All survivors match the in-app source's own checks line for line —
the port neither added nor removed coverage there.

Method note: the differential tests abort a corpus file at the first
mismatching vector, so one-at-a-time execution attributes each kill to
exactly one vector. The sweep found and fixed four real coverage holes
(`swork` recording, carried cross-pass dedup, buffered-stale
acceptance, inside-tree symlinks) plus one boundary vector
(zero-padded long PID); those fixes are committed (`swork=`,
`dedup-carried-quota`, `between-replace-buffered-stale`,
`escape-file-inside`, `malformed-zero-padded-long`) and the mutants
that exposed them now fail.

Accounting: 36 killed + 2 proven-equivalent survivors + 2 analyzed
without execution = 40 documented mutants. The round-0 report and
README claimed 46; that number was wrong — no rows were ever written
for the extra six, and this table is the complete record. Mutant IDs
M32, M37 and M38 were never assigned (numbering gaps, not missing
mutants); every other ID in M1–M40 plus M27b, M27c and M19-shift
appears below. Per-mutant execution logs (command plus failing
assertion or green run) live under
`tmp/muse-jobs/evidence/spark-v081-x5-cgroup/r2-mutant-*.log`
(round 1 ran the same 38 mutants with 32 kills; the round-2 sweep
re-ran all 38 against the four new killing tests).

## Executed and killed (36)

### Batch M — membership parser bounds and grammar

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M1: `input.len() > MAX` → `>=` | `src/membership.rs` byte bound | `byte-exact` (16384 → ByteLimit, want ComponentTooLong) | KILLED |
| M2: `rows > MAX` → `>=` | `src/membership.rs` row bound | `rows-32` (→ RowLimit, want HierarchyUnsupported) | KILLED |
| M3: `components > MAX` → `>=` | `src/membership.rs` component bound | `comps-64` (→ ComponentLimit, want Unrecognized) | KILLED |
| M4: `len > MAX` → `>=` | `src/membership.rs` component length | `comp-255` (→ ComponentTooLong, want Unrecognized) | KILLED |
| M5: id length `!= 64` → `< 64` | `src/membership.rs` `parse_container_id` | `long-id` (65-hex truncated to Recognized) | KILLED |
| M6: drop `to_ascii_lowercase` on id | `src/membership.rs` canonicalization | `upper-id` (uppercase leaks into the hint) | KILLED |
| M7: `docker-` unit → `Containerd` | `src/membership.rs` runtime mapping | `docker-systemd` (wrong runtime) | KILLED |
| M8: drop `has_v1` refusal | `src/membership.rs` v1 gate | `hybrid` (parsed instead of HierarchyUnsupported) | KILLED |
| M9: drop duplicate-`0:` refusal | `src/membership.rs` ambiguity gate | `dup-zero` (second path wins silently) | KILLED |
| M10: accept bad `\x` escapes | `src/membership.rs` `validate_escapes` | `escape-bad-hex` (no MalformedEscape) | KILLED |
| M39: drop `besteffort` QoS | `src/membership.rs` k8s cgroupfs | `k8s-fs-besteffort` (QoS skipped, no match) | KILLED |
| M40: id length `!= 64` → `!= 63` | `src/membership.rs` id length | `docker-fs` (64-hex no longer matches) | KILLED |

### Batch A — endpoint engine gates and reads

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M11: gate checks deadline before cancel | `src/acquire.rs` `gate` order | `cancel-beats-all` (→ DeadlineExceeded, want Cancelled) | KILLED |
| M12: `len >= PROBE` → `>` | `src/acquire.rs` oversize bound | `oversized` (16385 accepted into the parser) | KILLED |
| M13: drop endpoint-equality refusal | `src/acquire.rs` ABA comparison | `changed-bytes` (first read accepted) | KILLED |
| M14: read once, compare to itself | `src/acquire.rs` two-read shape | `healthy-docker` (`opens=1`, want 2) | KILLED |
| M15: drop `SampleScratch` zeroing | `src/acquire.rs` `Drop` | `sample_scratch_is_zero_before_deallocation` (recording allocator: freed probe bytes all zero) | KILLED |
| M16: gate skips `check_original` | `src/acquire.rs` liveness gate | `exited` (sampled despite exit) | KILLED |
| M35: ignore the post-open gate | `src/acquire.rs` second gate | `post_open_gate_is_observable_through_read_count` (sequenced source: refusal before the first read) | KILLED |
| M36: swap `started`/`ended` | `src/acquire.rs` interval | `healthy-docker` (`started <= ended` assert) | KILLED |

### Batch W — walk charges, bounds, and replacement

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M17: `charge` `>` → `>=` | `src/walk/limits.rs` all-or-nothing | `dirs-exact` (exact fit refuses) | KILLED |
| M18: `charge_work` ignores the checkpoint | `src/walk/limits.rs` cancel gate | `charge_work_honours_cancel_and_deadline_before_limits` (guard) | KILLED |
| M19: drop the `slice_end` check | `src/walk/limits.rs` discovery slice | `work_slice_fires_and_resume_converges_on_a_fixed_tree` (first pass completes) | KILLED |
| M20: charge duplicate candidates | `src/walk/limits.rs` pid dedup | `total-carry-refuse` (`swork` members re-charged) and `dedup-carried-quota` (spurious MemberLimit) | KILLED |
| M21: accept PID 0 | `src/walk/stream.rs` `finish_line` | `malformed-battery` (0 collected) | KILLED |
| M23: ignore resume-validate replacement | `src/walk/discover.rs` stale guard | `between-replace-buffered-stale` (stale buffered pid accepted) | KILLED |
| M24: `answer` ignores group invalidation | `src/walk/outcome.rs` | `answer_skips_invalidated_group_observations` (lib unit: invalidated group falls back) | KILLED |
| M25: skip EOF Absent insertion | `src/walk/sample.rs` valid-EOF path | `total-carry-exact` (ghost → Unknown, want Absent) | KILLED |
| M26: group fallback always None | `src/walk/sample.rs` per-group error | `sample-mixed-fallback` (Unreadable masked by outcome WorkLimit) | KILLED |
| M27: drop `NO_SYMLINKS` in `open_relative` | `src/walk/stream.rs` dir open | `open_relative_refuses_symlink_components` (lib unit: relative link refused) | KILLED |
| M27b: drop `NO_SYMLINKS` in `open_members` | `src/walk/stream.rs` leaf open | `escape-file-inside` (inside symlink followed, 99 leaks) | KILLED |
| M28: depth barrier `>` → `>=` | `src/walk/discover.rs` depth gate | `deep-limit` (barrier one level early) | KILLED |
| M29: fd barrier `+3` → `+4` | `src/walk/discover.rs` fd lookahead | `fds-exact` (exact fit refuses) | KILLED |
| M30: control gate `>=` → `>` | `src/walk/control.rs` deadline edge | `control_deadline_fires_at_exact_equality` (guard) | KILLED |
| M31: `cancel` CAS → plain store | `src/walk/control.rs` sticky first stop | `control_cancel_and_deadline_latch_with_first_stop_sticky` (guard) | KILLED |
| M34: digit cap `> 10` → `> 11` | `src/walk/stream.rs` PID grammar | `malformed-zero-padded-long` (`00000000001` accepted) | KILLED |

## Executed survivors (2, both proven equivalent)

| Mutant | Site | Proof |
|---|---|---|
| M27c: drop `RESOLVE_BENEATH` in `open_members` | `src/walk/stream.rs` leaf open | Equivalent. The opened path is the constant `c"cgroup.procs"` (line 283 of `src/walk/stream.rs`): one relative component, no `/`, no `..`, never absolute. Escaping the held directory needs `..`, an absolute path, a symlink hop, or a mount hop; the constant excludes the first two, the retained `RESOLVE_NO_SYMLINKS` excludes symlink hops, and the retained `RESOLVE_NO_XDEV` (line 287) excludes mount hops. `RESOLVE_BENEATH` therefore refuses nothing the retained flags allow, in every reachable state. Same-as-source. |
| M33: drop the `digits != 0` conjunct | `src/walk/stream.rs` `finish_line` | Equivalent. Invariant: `number != 0` implies `digits != 0`. Both start at zero (lines 73–74 of `src/walk/stream.rs`) and reset jointly (lines 87–88); the only growth of `number` is inside the digit branch (lines 160–165), which runs after `digits` increments (line 159), and `saturating_add` never wraps `digits` back to zero. No other line writes either field. The dropped conjunct is hence true whenever the kept `number != 0` is, so no reachable state branches differently. Same-as-source. |

## Analyzed without execution (2)

| Mutant | Site | Reason |
|---|---|---|
| M19-shift: slice bound `+1` | `src/walk/limits.rs` slice edge | Shifts per-pass counts under a work quota, which are getdents-batch dependent and deliberately unpinned (see `ORACLE.md`); the slice mechanism itself is pinned by `work_slice_fires…`. Executing would only re-prove the documented non-pin. |
| M22: descend before reading members | `src/walk/discover.rs` traversal order | A structural reorder, not a small mutant; the root-first semantics it would break are pinned by `root-beats-child` (root wins deterministically) and the `locset=` sibling cases. |

## Cited items

App items named above, one row each (copies of the `MIRRORS.md`
rows; the `caller_map` test resolves every copy).

```items
src/scope/inventory_cgroup.rs	charge	adda0afa10d351ee8ef7b1798f4f8be205b69f9861154213981e1d9b2b5cce38	-	ported fn
src/scope/inventory_cgroup.rs	open_relative	70385874d1b3b35bc02431995ca5d67999087b405f229e32fdde747833bc1529	-	ported fn
src/scope/inventory_cgroup.rs	open_members	4d936bd23f03af52956c8df401a1914b9dda3ab2ede1d1a290fb302aade79eda	-	ported fn
src/caller_metadata/acquisition.rs	SampleScratch	a9a67d9ff49ee5e9da5bea990eb25ce30bb61442c88b20a7c72bf45758a4445e	-	ported type
src/caller_metadata/acquisition.rs	gate	90bf086de1e66ab26dd46029de4026aeb3c50a2f8143f5cf815ebd5797f1c5b2	-	ported fn
src/caller_metadata.rs	ParseReason::MalformedEscape	ad67067f09c0e690182b8b84b48ee1429c8d85b64d24e071488fcd40ae312b5a	-	ported variant
src/caller_metadata.rs	ParseReason::HierarchyUnsupported	365e699a1c5ecc902527d4edd3dea761b27de43e5e573635634e8c6d20781fdf	-	ported variant
src/caller_metadata.rs	RuntimeHint::Containerd	3d648dc73759cc825d16715ef942fd6414b39314abb0574090919a46cb3ce465	-	ported variant
src/caller_metadata.rs	parse_container_id	ddf2106d4ca391c0d1bbbdf59feee352883cccd0f500a1e42792676957357d4b	-	ported fn
src/caller_metadata.rs	validate_escapes	398ed3e8dfcf7a3c363ce272fb1b5e23a8c2518a3050f0fc2062ee87e51b7b15	-	ported fn
```
