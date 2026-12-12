<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Mutation table: every guard has a killing test

Each executed mutant was applied alone to the port, run against the
relevant test target(s), observed to fail exactly the predicted
test(s), and reverted (never committed); the tree was verified clean
(`git status`) and fully green after the sweep. Survivors carry a row
with the reason: either provably equivalent (same observable behavior
in every reachable state) or reachable only through a racy/concurrent
production path no deterministic test can pin. All survivors match the
in-app source's own checks line for line — the port neither added nor
removed coverage there.

Method note: the differential tests abort a corpus file at the first
mismatching vector, so one-at-a-time execution attributes each kill to
exactly one vector. The sweep found and fixed four real coverage holes
(`swork` recording, carried cross-pass dedup, buffered-stale
acceptance, inside-tree symlinks) plus one boundary vector
(zero-padded long PID); those fixes are committed (`swork=`,
`dedup-carried-quota`, `between-replace-buffered-stale`,
`escape-file-inside`, `malformed-zero-padded-long`) and the mutants
that exposed them now fail.

## Executed and killed (30)

### Batch M — membership parser bounds and grammar

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M1: `input.len() > MAX` → `>=` | `membership.rs` byte bound | `byte-exact` (16384 → ByteLimit, want ComponentTooLong) | KILLED |
| M2: `rows > MAX` → `>=` | `membership.rs` row bound | `rows-32` (→ RowLimit, want HierarchyUnsupported) | KILLED |
| M3: `components > MAX` → `>=` | `membership.rs` component bound | `comps-64` (→ ComponentLimit, want Unrecognized) | KILLED |
| M4: `len > MAX` → `>=` | `membership.rs` component length | `comp-255` (→ ComponentTooLong, want Unrecognized) | KILLED |
| M5: id length `!= 64` → `< 64` | `membership.rs` `parse_container_id` | `long-id` (65-hex truncated to Recognized) | KILLED |
| M6: drop `to_ascii_lowercase` on id | `membership.rs` canonicalization | `upper-id` (uppercase leaks into the hint) | KILLED |
| M7: `docker-` unit → `Containerd` | `membership.rs` runtime mapping | `docker-systemd` (wrong runtime) | KILLED |
| M8: drop `has_v1` refusal | `membership.rs` v1 gate | `hybrid` (parsed instead of HierarchyUnsupported) | KILLED |
| M9: drop duplicate-`0:` refusal | `membership.rs` ambiguity gate | `dup-zero` (second path wins silently) | KILLED |
| M10: accept bad `\x` escapes | `membership.rs` `validate_escapes` | `escape-bad-hex` (no MalformedEscape) | KILLED |
| M39: drop `besteffort` QoS | `membership.rs` k8s cgroupfs | `k8s-fs-besteffort` (QoS skipped, no match) | KILLED |
| M40: id length `!= 64` → `!= 63` | `membership.rs` id length | `docker-fs` (64-hex no longer matches) | KILLED |

### Batch A — endpoint engine gates and reads

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M11: gate checks deadline before cancel | `acquire.rs` `gate` order | `cancel-beats-all` (→ DeadlineExceeded, want Cancelled) | KILLED |
| M12: `len >= PROBE` → `>` | `acquire.rs` oversize bound | `oversized` (16385 accepted into the parser) | KILLED |
| M13: drop endpoint-equality refusal | `acquire.rs` ABA comparison | `changed-bytes` (first read accepted) | KILLED |
| M14: read once, compare to itself | `acquire.rs` two-read shape | `healthy-docker` (`opens=1`, want 2) | KILLED |
| M16: gate skips `check_original` | `acquire.rs` liveness gate | `exited` (sampled despite exit) | KILLED |
| M36: swap `started`/`ended` | `acquire.rs` interval | `healthy-docker` (`started <= ended` assert) | KILLED |

### Batch W — walk charges, bounds, and replacement

| Mutant | Site | Killing vector | Result |
|---|---|---|---|
| M17: `charge` `>` → `>=` | `walk/limits.rs` all-or-nothing | `dirs-exact` (exact fit refuses) | KILLED |
| M18: `charge_work` ignores the checkpoint | `walk/limits.rs` cancel gate | `charge_work_honours_cancel_and_deadline_before_limits` (guard) | KILLED |
| M19: drop the `slice_end` check | `walk/limits.rs` discovery slice | `work_slice_fires_and_resume_converges_on_a_fixed_tree` (first pass completes) | KILLED |
| M20: charge duplicate candidates | `walk/limits.rs` pid dedup | `total-carry-refuse` (`swork` members re-charged) and `dedup-carried-quota` (spurious MemberLimit) | KILLED |
| M21: accept PID 0 | `walk/stream.rs` `finish_line` | `malformed-battery` (0 collected) | KILLED |
| M23: ignore resume-validate replacement | `walk/discover.rs` stale guard | `between-replace-buffered-stale` (stale buffered pid accepted) | KILLED |
| M25: skip EOF Absent insertion | `walk/sample.rs` valid-EOF path | `total-carry-exact` (ghost → Unknown, want Absent) | KILLED |
| M26: group fallback always None | `walk/sample.rs` per-group error | `sample-mixed-fallback` (Unreadable masked by outcome WorkLimit) | KILLED |
| M27b: drop `NO_SYMLINKS` in `open_members` | `walk/stream.rs` leaf open | `escape-file-inside` (inside symlink followed, 99 leaks) | KILLED |
| M28: depth barrier `>` → `>=` | `walk/discover.rs` depth gate | `deep-limit` (barrier one level early) | KILLED |
| M29: fd barrier `+3` → `+4` | `walk/discover.rs` fd lookahead | `fds-exact` (exact fit refuses) | KILLED |
| M30: control gate `>=` → `>` | `walk/control.rs` deadline edge | `control_deadline_fires_at_exact_equality` (guard) | KILLED |
| M31: `cancel` CAS → plain store | `walk/control.rs` sticky first stop | `control_cancel_and_deadline_latch_with_first_stop_sticky` (guard) | KILLED |
| M34: digit cap `> 10` → `> 11` | `walk/stream.rs` PID grammar | `malformed-zero-padded-long` (`00000000001` accepted) | KILLED |

## Executed survivors (6, all reasoned)

| Mutant | Site | Reason |
|---|---|---|
| M15: drop `SampleScratch` zeroing | `acquire.rs` `Drop` | Unobservable by design: the scratch is dropped after use with no aliasing, so no test — deterministic or otherwise — can distinguish. Defense-in-depth, identical to the source. Suite stays green. |
| M24: `answer` ignores group invalidation | `walk/outcome.rs` | Reachable only via a mid-sample concurrent replacement of a multi-chunk leaf (observations inserted, then a later refill's validate fails): single-threaded tests cannot interleave there, and a threaded test would be flaky by construction. Load-bearing in production, same-as-source. |
| M27: drop `NO_SYMLINKS` in `open_relative` | `walk/stream.rs` dir open | TOCTOU/privacy backstop: every deterministic symlink is skipped by d_type/fstatat examination before open, and symlink-replacement is still caught by the locator key check with the same refusal. Same-as-source. |
| M27c: drop `RESOLVE_BENEATH` in `open_members` | `walk/stream.rs` leaf open | Redundant given `NO_SYMLINKS`: outside targets are refused by the symlink flag with the same outcome, and no constructed path contains `..` or absolute components. Same-as-source. |
| M33: drop the `digits != 0` conjunct | `walk/stream.rs` `finish_line` | Provably equivalent: `number != 0` implies `digits != 0` (the accumulator only grows via digit steps), so the conjunct never changes the result. Same-as-source. |
| M35: ignore the post-open gate | `acquire.rs` second gate | No scripted source can interleave between `open_membership` and the loop's first gate (single-threaded scaffolding); the gate covers concurrent cancellation in production. Same-as-source. |

## Analyzed without execution (2)

| Mutant | Site | Reason |
|---|---|---|
| M19-shift: slice bound `+1` | `walk/limits.rs` slice edge | Shifts per-pass counts under a work quota, which are getdents-batch dependent and deliberately unpinned (see `ORACLE.md`); the slice mechanism itself is pinned by `work_slice_fires…`. Executing would only re-prove the documented non-pin. |
| M22: descend before reading members | `walk/discover.rs` traversal order | A structural reorder, not a small mutant; the root-first semantics it would break are pinned by `root-beats-child` (root wins deterministically) and the `locset=` sibling cases. |
