<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Working on p11scope

Start with [scope](README.md), [contribution terms and checks](CONTRIBUTING.md)
and [build prerequisites](docs/development.md). For behavior see the
[operator guide](docs/usage.md). For releases follow [RELEASING.md](RELEASING.md).
These instructions stand on their own in the public repository.

## Development workflow

Finish one observable change at a time. For a refactor, start with the live
caller, the decision or state it needs, and the test that would expose a wrong
decision. Prefer a private module unless another consumer or build boundary
actually needs a crate.

- Put the rule and its state in one place. Switch real consumers to it, remove
  the duplicate implementation and check the affected caller. A parallel copy,
  a new file, a forwarding wrapper or a passing build alone leaves the transfer
  open. Give any temporary adapter a removal condition. Keep distinct semantics
  separate even when two paths look similar.
- Keep behavior changes separate from mechanical moves. Preserve the existing
  behavior with focused examples and compare old and new results where useful.
  Use the project's move checks when claiming a pure move. Review a mixed
  change as such. Keep historical evidence intact.
- Fix regressions introduced by the change and failures that invalidate its
  test or an actual prerequisite. Compare an ambiguous failure with the base
  using the same selector and configuration. Record independent failures once
  and keep working on unaffected code. Escalate serious correctness or privacy
  problems promptly. A failed required check still blocks the relevant gate.

## Code and build boundaries

- `src/` owns userspace observation. `crates/ebpf/` is a separate kernel
  workspace. `crates/ebpf-common/` defines shared data. Keep provider execution
  in the separate `crates/discover/` helper and manifest contracts in
  `crates/manifest/`. Preserve SPDX identifiers and license boundaries.
- Use the compiler pinned in `.release-rust-version`, Rust 2024, Linux x86-64
  and the documented ia32 target support. Use `mise exec -- ./scripts/cargo.sh`
  for host Rust commands. Edit dependency inputs, never generated
  `third-party/src/`. Check both manifests and lockfiles when relevant.
- Preserve the [privacy allowlist](docs/privacy/allowlist-v1.md), its
  [v2 extension](docs/privacy/allowlist-v2.md) and only the explicitly approved
  parts of [v3](docs/privacy/allowlist-v3.md). No implicit expansion, payloads,
  keys or PINs. Change [profile v3](docs/schema/observed-profile-v3.md) and
  [inherited v2 semantics](docs/schema/observed-profile-v2.md) only with the
  corresponding producers, consumers, documentation and fixtures.
- Discovery, attachment, observed calls, attribution and attestation are
  different claims. Report unknowns, refusals, loss and `PARTIAL` honestly.
  Preserve manifest and physical identity checks. Btrfs can give different
  devices for a held FD and a mapping. Follow `scripts/mapped-provider-pin.py`
  and `KernelSelfMappingProbe` to hash and map the same held FD. Never reopen
  it by name or copy the expected device from a fixture or capture.

## Verification

Follow [V0–V4 and the canonical commands](CONTRIBUTING.md#verification).

- **V0** covers documentation and process. Check references, commands, public
  export boundaries and whitespace. For scripts, exercise the changed behavior.
- **V1** tests the smallest real owner and relevant caller. Start with a
  normal case and a counterexample that distinguishes the bug. Use existing
  named contract tests. List selectors and check actual execution. Prefer
  assertions on outputs, state and errors over source layout. Retain source
  checks where location or dependency direction is itself the contract.
- **V2** runs fmt, check, strict Clippy and affected integration tests on the
  combined batch. Check downstream consumers. Independently review interface,
  BPF, ABI, privacy, ownership, concurrency and lifecycle changes before
  dependent activation. Recheck a fix and its affected neighbors.
- **V3** runs the complete host gates including all required shards and
  `artifact_contracts` on the assembled candidate and required checkpoints.
  Equivalent complete CI at the same revision and configuration counts once.
- **V4** exercises the required actual installs, providers, kernels, BPF loads,
  privileged cells, performance and upgrades on matching builds. Run an
  affected live check early when the decision depends on it. Keep the final
  candidate requirements intact. Skips, cancellations and stale results
  cannot establish a pass. Track ignored and feature-specific cases explicitly.

### Testing event processing without live probes

For userspace regressions, feed a small synthetic sequence into the production
consumer. Use [RecordSource and ScriptedRecords](src/events.rs) for records,
busy heads and discards. For semantic decisions script [CaptureIo](src/semantic_capture.rs)
inputs such as time, health, scan results and attachment receipts. Substitute
only I/O. Exercise the actual decoder, drain or state transition under test.

Start with `staged_events_preserve_ring_order_exactly_once` for repeated polls
and `staged_events_surface_kernel_discards_at_consume_time` for loss. Check
per-caller outcomes as well as totals. Test missing evidence separately from
a delayed valid receipt. Use only approved synthetic fields. Keep raw captures
out of fixtures. These tests run without loading probes. Building the observer
can still build BPF. Actual emission, verifier limits, attachment and timing
need real workloads.

## Builds and collaboration

Use one primary checkout and one warm build per compatible configuration by
default. One person or agent edits at a time in a shared tree. The integrator
controls the index, commits, branch changes and expensive tests. Others can
inspect a pinned revision with `git show` or `git diff` and review results.
Keep the source stable during validation. Isolate genuinely concurrent edits
in a linked worktree with its own build outputs. Never reuse Cargo target or
build directories across checkouts or incompatible configurations. Reuse an
unchanged test binary for multiple selectors in the same build. Rebuild after
relevant changes.

- Serialize heavy work on shared resources. Bound fixture concurrency separately.
  Set `umask 022` and export a short, private, disk-backed `TMPDIR` (0700).
  Check space on the actual source, build and temporary filesystems. Keep active
  caches. Remove only known idle outputs you own, including redirected build
  directories. Protect sources, input dependencies, other work and active jobs.
- Distinguish mandatory host and test limits from timeouts and resource
  thresholds you set. If a watchdog stops a job, check which rule fired,
  whether the job was progressing and what the system reported. Correct
  false triggers in your own safeguards before retrying or escalating.
  Preserve required limits and enough headroom for other work.
- Register changed Python suites and run
  `python3 -I scripts/run-python-suites.py --check` before pushing. Use that
  runner for affected standalone suites. Probe provider paths on each host.
  Honor host locks and permissions for privileged, container and VM tests.
  Add the corresponding live cells when shipping a new mode or scope.
  Preserve kernel, privileged and packaging coverage when changing CI.
- Batch pushes. Check the actual workflow triggers and results before requesting
  CI. Keep merge checks, coverage, manual qualification and release jobs
  distinct. Preserve the first failure and all required checks. Diagnose before retrying.

## Changes and Git history

Inspect status and preserve unrelated edits. Commit verified increments using
the configured contributor identity and `<area>: <imperative summary>`. External
contributors follow the sign-off rules. Owner commits need no sign-off.
Keep history flat with fast-forward or cherry-pick. Preserve source commits.
Pushing and rewriting history require authorization. Testing grants no permission
to publish or deploy.

Report the change, tested revision, results and remaining risks briefly. Keep
internal plans, local logs, captures, generated trees, binaries and credentials
out of public source. No routine evidence archive is needed.

## Ownership verification stages

Exact unchanged historical movecheck debt is not a development or working-branch
integration hold. Use the stage rules in [Development](docs/development.md#ownership-verification).
Do not normalize a mixed commit into a pure move, add debt without owner
approval, ignore a new or altered diagnostic, or claim coverage of an
unchecked range. Functional, privacy, and release gates still apply.
