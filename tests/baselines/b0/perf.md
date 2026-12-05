<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# B0 perf record (fedora, exclusive lane, 2026-12-05)

Method: `scripts/bench-overhead.sh` defaults (RUNS=5, N_CALLS=1000000,
WARMUP_CALLS=1000), back-to-back in one exclusive window
(18:56:44-19:04:41 UTC), kernel 7.3.4-200.fc44.x86_64,
AMD Ryzen AI 9 HX PRO 370. Observer binaries: B0 release
(`36825f87…f2b`) and v0.7.2 release (`4d416bbd…7d7`) built on um790
with identical flags. Logs: `perf-b0.log`, `perf-v072.log`
(RC=0 both, 0 invalid samples each).

Taskdir-only deviations (repo script untouched; fedora forbids
in-tree builds and uses `/usr/lib64/pkcs11`):

- D0: prebuilt binaries (env `BENCH_OBSERVER`), no cargo build,
  `sudo -n`, fedora SoftHSM path.
- D1: bounded-trace oracle step skipped. The repo oracle
  (`lane-bench-overhead-oracle-1.py`) counts prose header/summary
  lines as events, so it demands `<= 1` non-prefix line where the
  current product always emits 7 (3 headers + 1 event + 3 summary);
  it cannot pass on either binary. Truncation itself verified
  manually on both: exactly 1 event plus
  `TRUNCATED at 1 events (--max-events 1)`.
- D2: `measure_trace` retried up to 3 attempts (logged). The attach
  gate races a late marker: the supervised pid exits 0 while the
  marker lands seconds later (both binaries; pre-existing).
- D3: 5 s grace recheck in the attach gate before failing.

Grace hits this record: B0 0, v0.7.2 1. No per-run retries used.

## Results (median of 5, 1M calls each)

| condition | B0 median ms | B0 overhead ns/call | v0.7.2 median ms | v0.7.2 overhead ns/call |
|---|---|---|---|---|
| unobserved | 1225.3 (1190.5..1293.6) | 0.0 | 1258.5 (1141.3..1331.4) | 0.0 |
| profile --mode metrics | 7570.7 (7442.7..7863.0) | 6345.4 | 7443.7 (7118.3..8063.3) | 6185.2 |
| profile --mode profile | 11664.0 (11111.9..11680.1) | 10438.7 | 11385.6 (11119.7..12059.3) | 10127.0 |
| trace | 10248.9 (9986.7..11207.3) | 9023.6 | 10448.3 (9996.8..11642.9) | 9189.8 |

Overhead deltas B0 vs v0.7.2: metrics +2.6%, profile +3.1%,
trace -1.8%; all within the runs' min..max spreads. No perf
regression. B0 is neither faster nor slower than v0.7.2 by a
measurable margin on this host.
