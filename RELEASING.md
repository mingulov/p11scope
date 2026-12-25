<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Releasing p11scope

The owner's runbook for a fully packaged release. The published
[v0.4.0 tag](https://github.com/mingulov/p11scope/tree/v0.4.0) was an intermediate
source checkpoint with explicit P0 selection, no new binary assets and open
installed/package acceptance; it does not claim completion of this runbook.
The versioned examples below use the `0.5.0` manifest spelling. For a
new release, choose an unpublished version and fresh output paths; do not
recreate or move existing tags.

The release build uses network access and pins its source dependencies (lockfiles, the
`pkcs11-components` Git revision and hash-pinned patched crates), Rust
toolchains and digest-pinned build images. The builder records the effective host
tools and source tree in its receipt. Binary byte reproducibility has not been
established by independent builds. A full offline source export is an optional
capability, described in [docs/build-offline.md](docs/build-offline.md); the
attached source export uses network access for remaining dependencies.

Run the steps in order when assembling the final candidate. During development,
use focused regression checks per fix and affected checks at coherent integration
checkpoints; complete candidate gates follow convergence. The release receipt
binds the tree of `HEAD`. Finish tracked edits before final hosted CI and artifact
publication. Later edits invalidate affected checks and any whole-tree package
bindings; reconcile those on the final revision. Keep earlier functional results
labelled with their actual revision rather than restarting unrelated checks or
describing an old CI run as an exact-new-commit result.

## Version and schema-identifier rules

- The product version lives in two manifests: the root `Cargo.toml` and
  `crates/discover/Cargo.toml` carry the release version and must agree
  (`scripts/package-release.py` refuses to package when they differ). Every
  other crate is internal and stays `0.0.0`.
- Report schema identifiers are versioned separately from the product. They
  are opaque, exact dispatch keys: the apparent major/minor spelling grants
  no compatibility, and a consumer dispatches on the exact string. A release
  never renames a schema in place; an incompatible change ships under a new
  identifier with its schema document beside it.
- The current identifiers are `p11scope/observed-profile/v3` and
  `p11scope/observed-profile/v3-metrics` (profile lanes),
  `p11scope-manifest/5` (optional discovery input),
  `p11scope/inventory/v1` and `p11scope/inventory-events/v1` (inventory),
  `p11scope/inventory-diff/v1` (offline comparison),
  `p11scope/inventory-diagnostics/v1` (diagnostics), and
  `p11scope/inspect/v1` / `p11scope/inspect-system/v1` (inspection). Each is
  defined under [docs/schema](docs/schema) except `p11scope-manifest/5`,
  whose contract is code in
  [crates/manifest/src/manifest.rs](crates/manifest/src/manifest.rs)
  (the `SCHEMA` constant and its writer); the historical v2 profile
  documents keep their old shape.

## 1. Freeze the candidate

- Integrate release work into `main` with cherry-picks or a fast-forward and
  check out the exact commit to tag. A release branch can stage and test the
  candidate first. When `main` is
  an ancestor of that branch, use a fast-forward to preserve the candidate
  commit. A merge commit, squash, rebase or history rewrite changes its
  identity; reconcile source-bound receipts and run the affected gates on
  the final commit before tagging. Exception (REL-1): a `main` join commit
  whose tree equals the qualified candidate's tree keeps the candidate's
  gated identity, so the gates that ran on the candidate still cover it.
  The tree must be clean, including untracked files:
  `git status --porcelain=v1 --untracked-files=all` prints nothing.
- Confirm the versions: `Cargo.toml` and `crates/discover/Cargo.toml` both
  say the release version (`0.5.0`). The other crates are internal and stay
  `0.0.0`.
- Set the version heading in `CHANGELOG.md` to `## [0.5.0]` (drop
  ` - UNRELEASED`). Put the actual
  publication date in the GitHub release. Every tracked text change must land
  before final CI and artifact builds.
- Point the DaemonSet default at the release's published observer image: set
  `image:` to `ghcr.io/mingulov/p11scope:<version>` with
  `imagePullPolicy: IfNotPresent` in `deploy/k8s/20-daemonset.yaml` and move
  the three e2e image anchors (`scripts/kind-e2e.sh`,
  `scripts/cold-pod-e2e.sh`, `scripts/knative-e2e.sh`, including their
  `--self-test` pins) to the same tag. The tag itself publishes in step 7;
  until that push the default is forward-dated by construction. Pre-release
  checkouts keep the locally built `p11scope-observer:1` default (`Never`),
  which `tests/python/test_deploy_defaults.py` pins.
- Resolve release placeholders, then check that none remain:

  ```sh
  git grep -n 'TODO[(]release)'   # must print nothing
  git grep -n 'TODO[(]delta)' -- docs CHANGELOG.md   # must print nothing
  git grep -n 'TBD-MEASURED\|TBD-QUALIFIED' -- docs CHANGELOG.md   # must print nothing
  ```

  Keep earlier candidate measurements revision-specific in `CHANGELOG.md`.
  Final CI URLs, artifact hashes, release-receipt identity and live lane results
  belong in `docs/releases/<version>.md`, linked from the short GitHub release
  notes, outside the commit they qualify.
- `crates/ebpf-common` is compiled into both the GPL-2.0-only BPF object and
  the GPL-3.0-or-later observer, so it is GPL-2.0-or-later. Confirm no
  GPL-3.0-only or Apache-2.0-only code has entered the BPF build
  (`cargo tree -e normal` in `crates/ebpf`).

## 2. Confirm the dependency versions are released

The `pkcs11-types`/`pkcs11-module` crates come from crates.io (there is no
Git dependency left to keep fetchable). The released version in every
manifest that names them (`Cargo.toml`, `crates/discover/Cargo.toml`,
`crates/ebpf-common/Cargo.toml`) must match both lockfiles (`Cargo.lock`,
`crates/ebpf/Cargo.lock`), including the registry checksums:

```sh
grep -h 'name = "pkcs11-' -A3 Cargo.lock crates/ebpf/Cargo.lock
```

Moving to a newer crates.io release is a dependency upgrade that needs the
full checks and qualification again.

## 3. Get a green hosted CI run on the exact commit

Push the frozen commit to a `test/**` or `dev/**` branch. `ci`,
`privileged-tests` and `upgrade-cells` start on it; each ends in one job named
`gate`. A release needs all three green for its content, and for a tag also
`gate-full` of `privileged-tests` (below). Keep that
branch free of further pushes during qualification: a newer push to the same
branch cancels the running one.

A workflow does not repeat what is already green. Its `plan` job computes a
key per job group from the git tree of the paths the group depends on
(`scripts/ci/reuse-groups.json`). A run that passed the group stored that key.
The stored key only points at the run: the group is covered and skipped when the
run behind it is of the same workflow file and repository, was started by a
push, a dispatch or the schedule (not a pull request), passed every job of the
group, and the key recomputed from the tree of its commit is the same. Any
mismatch or API error runs the group. The plan's summary names the covering
run. A gate succeeds when every group ran green or is covered. When all of
them are covered the gate job is skipped and `plan` has a `covered: gate`
step, so a push of unchanged content to `main` is one short job per workflow.
Stored keys last 30 days. A dispatch with `reuse` switched off, and the weekly
scheduled run, ignore them.

A gate also stores a red marker for a group that failed. A pass of the same
content counts only when every job of the group finished after the newest
failure of another run, for the planner and for `package-preview`, so a later
failure withdraws an earlier pass until the whole group passes again. Repeating
the failed jobs of a run counts against that run's own earlier failure. A
failure under any lib campaign (`default`, `long`, `all`) withdraws the pass of
every campaign.

`cargo audit` and the advisory check of `cargo deny` change their answer without
a change of the code. They are the `advisories` job
(`scripts/ci/advisories.sh`), which is never covered and runs for every commit.

`task/**` and `split/**` pushes run the light split proof only.
`integration/**` updates qualify via their open PR. PRs and merge queues test
merge results, not the frozen release SHA. Ordinary tag pushes do not repeat
these checks; the release-specific workflows keep their own gates.
A pull request from a branch of this repository that has its own push run
(`main`, `dev/**`, `test/**`) starts no second test run; the push run covers
it. Pull requests from forks and from other branches run as usual.
Coverage runs weekly and on request (`coverage.yml`, with the floor in
`.coverage-floor`); it is not a condition for a release.

`bpf-noninterference` follows `tests`, including when tests fail. It first
runs the repeat-baseline control on reviewed baseline
`ad01d1b65bf980403aa652f140ce06088e9d591d` twice, then compares that
baseline with the exact candidate commit in a fresh integration snapshot.
Use the reviewed `BASELINE` in
`.github/workflows/ci-bpf-noninterference.yml`; earlier baseline
results retain their actual revisions.
Advance the baseline only after reviewing intentional BPF changes, not to
clear an arbitrary comparison failure. All bytes
of the three default BPF objects must match in the same pinned tool/header environment;
a proven BTF type-order-only permutation (identical sections, same BTF
meaning) is accepted with a recorded `btf-order-only` verdict instead of
failing the gate. Its
separate artifact retains commands, source and tool receipts, object digests
and section summaries on success or failure.
After root/BPF acquisition, it fetches the selected pinned nightly's installed
`library/sysroot/Cargo.toml` with `--locked` before the offline build. Receipts
bind that manifest and `library/Cargo.lock` before/after and between snapshots;
the toolchain source inputs must stay unchanged.
The checker's command runner applies timeouts; later text parsing rejects stdout
over 64 MiB. Captured
stdout/stderr files have no byte cap and can consume disk until a command exits
or times out, including a failed build whose output is retained without parsing.
This gate does not qualify the separate identity object on a live kernel.

For a restricted network environment, pass both `--baseline-offline-payload ABS`
and `--candidate-offline-payload ABS` to the checker. Each snapshot admits its
payload against its own committed offline recipe using the existing complete
validator. The checker copies validated inputs into owned scratch, generates
only the exact source replacement config, and uses locked offline fetches and
offline nested Cargo in a fresh private home for each build. Receipts bind the
supplied and copied payloads, config and coordinator helpers before and after
execution. Use the released payload for both sides of the R/R diagnostic.
The ordinary acquisition path also fetches nightly sysroot dependencies;
root/BPF fetches alone do not provide that closure. Payload mode does not
establish hosted online/network qualification, which still needs real CI
evidence.

Then dispatch `ci` manually on the same ref (Actions → ci → Run workflow,
`release_preview` selected). The job rebuilds the FULL and P0 musl observers,
builds the observer/holder container images (the observer image holds the FULL
binary; hadolint and kubeconform checks cover `deploy/`), runs the official
builder receipt for each capture mode, and assembles the notices, source export
and one public candidate per mode. The `release-preview-public-assets` and
`release-preview-public-assets-p0` artifacts have 30-day retention. The
separately labeled container SBOM (`sbom-observer-container-preview`) describes
the preview container image, not the official release bytes. Keep the local
builder receipt while packaging,
verification or active debugging needs it; this does not require a permanent
private archive. The full hosted receipt remains on the runner only during
verification. Actions logs contain a small status, source identity, tree and
digest-checker summary; record their run URL and result.

For package-only work after a successful `ci` run, dispatch
`package-preview` on the **same commit**, with `accepted_ci_run_id` set to that
actual `ci.yml` run ID. `capture_mode` selects `full`, `p0` or `both` (default
`both`); `jobs` selects a canonical integer from 1 through 16 (default `2`).
The workflow requires the selected run to have completed successfully in this
repository, on the checkout's exact SHA and tree, with its `gate` job green (or
covered, as above) in that run's current attempt. It does not take a gate's
word for a covered group: it proves each one again from the covering run, as
above, and it runs `scripts/ci/advisories.sh` itself before anything is built.
It also requires `gate` of `privileged-tests` (the root tests: lib, kernel and
installed cells, default campaign) and of `upgrade-cells` for the same content.
No run ID is named for these two: each group is proved from the runs that
stored its key, so a commit whose root tests never ran or are still running is
refused. Keys last 30 days. A missing, failed or unexecuted gate, an unproved
group and API errors refuse; there is no automatic search for a different `ci`
run. Dispatch `package-preview` from the release tag or `main` so the file
attestations name that ref, not a `tmp/ci` branch.

A FULL `pkcs11-check` green on the exact candidate SHA gates release
tags: dispatch `privileged-tests` on the candidate with `only` set to
`pkcs11-check-full` and require `gate-full` green before tagging. That starts
the release build and the full suites and nothing else. The weekly run covers
`main` only, never a release branch, so a candidate staged off `main` always
needs this dispatch. A later push does not cancel it. `package-preview`
validates the covering run (`accepted_pkcs11_full_run_id`).

Each selected package mode gets its own ordinary `ubuntu-26.04` runner,
official `build-release.sh --capture-mode MODE --jobs N`, successful receipt,
source export, notices and package validation before its own public upload.
All final-binary canaries, helper, static and hostile-target checks stay in the
official builder. FULL and P0 upload independently as
`release-preview-public-assets` and `release-preview-public-assets-p0` in this
separate run; a P0 failure does not withhold successful FULL assets. Both
required mode results still need to pass for a release. No private receipts,
capture or logs are uploaded. The Docker runtime artifact downloader
(`scripts/download-runtime-observer.py`, through the `docker-runtime`
workflow's `preview_run_id`) accepts these run IDs: a completed exact-source
`package-preview` dispatch whose `validate` and `package-full` gates succeeded
supplies the FULL `release-preview-public-assets` artifact.

The preview workflow passes a version-neutral `source.tar.gz` from the exporter
to the packager. The packager validates the archive's recorded revision and
derives the public source filename from the manifests. Inspect the actual output
`RELEASE.json` and `SHA256SUMS` for the candidate's version and source identity.
Select `privileged_e2e` in the manual dispatch for the four actual
PID/system × metrics/profile capture cells. The `privileged-e2e` job runs on
ordinary GitHub-hosted `ubuntu-26.04`; no external or self-hosted runner is
required. Missing capabilities or failed count/window checks fail the job.
Record the run URLs and exact source SHA for the release notes. A job
judged environmental is an explicit, written decision, never an ignored red
badge.

The workflow needs no secrets: it uses only the default `GITHUB_TOKEN`
(`contents: read`, plus `actions: read` for the `plan` job's key lookup). Its
caches hold only the cargo-installed tool binaries and the debug build
products of `lint`, `tests` and `contracts`; every job still reconstructs and
fetches its dependency sources.

## 4. Run the privileged qualification

On a quiet Linux x86-64 host, live capture requires demonstrated
`uprobe_multi` load and self-link capability under the current credentials,
normally Linux 6.6+ or a working backport. Kernel version alone does not admit
a host. Safe scoped Singles remains available on eligible hosts; PID Multi
also requires its independent kernel PID-filter proof.

Run the planned source-level qualification against the frozen commit: the
selected release-matrix assertions (`scripts/qualify-release-matrix.sh`;
see [docs/qualification/release-matrix.md](docs/qualification/release-matrix.md)),
privacy canaries, container lanes and overhead re-bench. The matrix's six
default positive lanes are 6.6.157, Ubuntu 6.8.0-142-generic, 6.12.111,
6.18.58, 7.2.6 and the host. Keep the separate unsupported-host refusal/offline
control; do not restart stock 5.15/6.1 positive or verifier-headroom campaigns.
Older registered labels serve explicitly selected backport or historical
inputs, not a claim of current stock old-kernel live support. Start with a plan.
For prebuilt execution, set `candidate_sha`, `bin_dir` and `candidate_receipt`
to the selected commit, binary directory and its actual build-produced receipt;
guest storage/account prerequisites are described in the matrix guide:

```sh
scripts/qualify-release-matrix.sh --dry-run
scripts/qualify-release-matrix.sh --rev "$candidate_sha" --bin-dir "$bin_dir" \
  --candidate-receipt "$candidate_receipt"
```

Record exact commands, source SHA, kernels, lanes, pass and skip counts,
and the binaries actually used. A lane that builds its own binary validates
that source, not the packaged bytes. After step 5, run every artifact-specific
qualification claimed in the release notes against the official `work/dist/`
binaries and record their hashes. Do not promote earlier candidate runs to
final tagged-artifact qualification. A fix found here invalidates the affected
results. Select the updated candidate, repeat the affected qualification and
reconcile its build/package bindings before the final candidate gates; do not
restart unrelated qualification for every fix.

## 5. Build the release artifacts

`scripts/build-release.sh` is the only path to the official bytes. It builds
the FULL static observer (default features, musl, `+crt-static`, build-host
paths remapped), with `--capture-mode p0` selecting the P0 variant
(`--no-default-features --features stub-object-attributes`) for the
verifier-budget lane; it builds the discover helper for
glibc and musl in digest-pinned containers, and runs the canary, attach and hostile-target
smokes against the packaged binaries. The helper lane
(`scripts/verify-discover-containers.sh`) pins `rust:1.99.1-bookworm`,
`rust:1.99.1-alpine3.22` and the `ubuntu:noble-20260810` run image by digest.
The Rust images follow the release compiler as soon as the registry has them; on
2026-12-25 it had none for 1.101.0, so the helper is still built with 1.99.1.
FULL and P0 official bytes embed the journal object and the birth marker, and the official build strips caller switches.
Qualify the packaged FULL bytes on the release candidate before publishing.

Ordinary source builds default to FULL; `--no-default-features` alone does not
select P0. The packager records `p11scope_features: []` and a FULL scope with
object-attribute capture enabled by default, and `["stub-object-attributes"]`
with a P0 scope (capture disabled) under `--capture-mode p0`, in the top-level
and bundled `RELEASE.json`. This describes the official builder configuration
per capture mode; report the runtime object-capture disclosure when qualifying
packaged binaries. Qualify the packaged FULL bytes on the release candidate before publishing.

Requirements: a non-root user with passwordless `sudo` (`sudo -n true` must
succeed), a working Docker daemon, SoftHSM2 at
`/usr/lib/softhsm/libsofthsm2.so`, every tool in the script's
`RECEIPT_TOOL_INVENTORY` on `PATH` (including `bpftool`,
`llvm-objcopy`, `llvm-readelf`, `setpriv`, `softhsm2-util`, `file`), none of
the inherited build inputs in `RECEIPT_BUILD_INPUTS` set (`RUSTFLAGS`,
`CARGO_*`, `RUSTUP_*`, `RUSTC_WRAPPER`, `CC`, `CFLAGS` and the
`P11SCOPE_PREPARED_*`/`P11SCOPE_PRODUCT_BUILD_MODE` seams), a safe `TMPDIR`,
no untracked `.cargo/config.toml`, and the pinned toolchains:

```sh
rustup toolchain install 1.101.0 --profile minimal --component rustfmt,clippy
rustup target add --toolchain 1.101.0 x86_64-unknown-linux-musl
rustup toolchain install nightly-2026-05-20 --profile minimal --component rust-src
cargo +1.101.0 install bpf-linker --version 0.10.4 --locked
python3 -I scripts/prepare-dependencies.py
cargo +1.101.0 fetch --locked
cargo +nightly-2026-05-20 fetch --locked --manifest-path crates/ebpf/Cargo.toml
```

The stable version above is the release compiler, single-sourced from
`.release-rust-version` (currently 1.101.0); the release scripts and CI read
that file rather than pinning a literal. The `bpf-linker` version matches
`CI_TOOL_BPF_LINKER` in `.github/workflows/ci.yml`.

The driver checks the host tool selection before building:

- The `rustup` on `PATH` must be rustup itself. A version manager's shim
  (for example mise's) rejects `rustup which --toolchain`, and the driver
  exits 77; put `~/.cargo/bin` first on `PATH`.
- A version manager may also inject `CARGO_HOME`, `RUSTUP_HOME` or
  `RUSTUP_TOOLCHAIN`, which the release preflight rejects. If these select
  only the standard homes and the pinned toolchain, remove those inherited
  variables when launching the driver, for example
  `mise exec -- env -u CARGO_HOME -u RUSTUP_HOME -u RUSTUP_TOOLCHAIN scripts/build-release.sh /var/tmp/p11scope-release/v0.5.0`.
  A custom Cargo or rustup home requires a separate build environment.

The discover helper lane creates one dedicated Docker bridge with automatic
subnet allocation, records its identity and subnet, and removes it after its
owned containers. Its containers must resolve and reach the Ubuntu and Alpine
package archives. This avoids relying on Docker's default bridge, whose subnet
can overlap the host's DNS network (for example, WSL2 NAT at `172.17.x.x`
against `172.17.0.0/16`). No Docker daemon restart is needed. If network setup
or package access still fails, retain the failed receipt and inspect the
recorded network and the host's resolver configuration before retrying, or use the
`release-preview` CI job.

The driver accepts an optional `--capture-mode full|p0` before the evidence-root
argument (default `full`); the single-argument invocation keeps working. The
evidence root is an absent absolute path whose parent is an existing private
directory outside the checkout; the receipt records the selected `capture_mode`
fact:

```sh
mkdir -p -m 700 /var/tmp/p11scope-release && chmod 700 /var/tmp/p11scope-release
scripts/build-release.sh /var/tmp/p11scope-release/v0.5.0
# P0 variant: scripts/build-release.sh --capture-mode p0 /var/tmp/p11scope-release/v0.5.0-p0
```

Use `--jobs N` before the evidence-root argument to select a Cargo build budget
of 1 through 16 jobs, for example `--jobs 2`. Only canonical decimal integers
are accepted; duplicate, missing and out-of-range values fail before the
driver creates its receipt or starts work. The selected budget reaches the
sealed host builds, nested BPF builds and both owned discover-helper build
containers. The standalone helper driver accepts the same option before
`--lane14-facts ABSENT_ARTIFACTS_FILE`.

Omitting `--jobs` keeps Cargo's existing scheduler defaults. Inherited
`CARGO_BUILD_JOBS` is removed by the release seal; select the option explicitly.
The parent receipt and helper facts record `build_jobs` as the selected integer
or `cargo-default` when omitted. The upper bound is a policy limit, not a CPU
or memory reservation: follow the build host's lane and concurrency rules.
This option does not change target directories or Docker daemon settings.

The body prints `=== build-release: ALL OK ===` before the finalizer runs.
Accept the build only when the script exits zero, the receipt's `status` file
contains `0`, and `facts.log` records `terminal_status` and `checker_status`
as `0`. The marker alone is not a success verdict. `facts.log`, `stdout.log`,
`stderr.log` and `artifacts/` form the builder receipt; keep it intact through
packaging and verification. Completed build caches and temporary full logs do
not require permanent retention once active work no longer needs them.
The binaries are in `work/dist/`: `p11scope` (static musl observer),
`p11scope-discover-glibc`, `p11scope-discover-musl`, and `p11scope-discover`
(a copy of the glibc helper). The duplicate is for the smoke lane; package
the explicitly named glibc and musl outputs. The builder binds the four files
to `artifacts/release-artifacts.sha256` with
`scripts/release-artifacts.py record` and re-verifies the binding before it
publishes `status`.

Record the build facts for the release notes:

```sh
cd /var/tmp/p11scope-release/v0.5.0/work/dist
rustc +1.101.0 -V; rustc +nightly-2026-05-20 -V; bpf-linker --version; clang-18 --version
if strings -a p11scope | grep -Fq -- "$HOME"; then
  echo 'release binary embeds build-home path' >&2
  exit 1
fi
cd - >/dev/null
```

The official builder's smoke lanes run against the exact binaries copied into
`work/dist/`, including its packaged static observer and glibc helper. Record
those commands and results from the receipt. An external kernel, container or
long-running lane counts as final-artifact qualification only if it actually
uses these prebuilt bytes; record the binary SHA-256 with its result. A lane
that builds its own binary remains source qualification. Describe only lanes
that ran in the final release notes.

## 6. Package the release assets

`scripts/package-release.py` makes three versioned tarballs from the official
binaries:
`p11scope-0.5.0-x86_64-linux-musl.tar.gz`,
`p11scope-discover-0.5.0-x86_64-linux-gnu.tar.gz`, and
`p11scope-discover-0.5.0-x86_64-linux-musl.tar.gz`. Each archive has one
same-named top-level directory containing an executable named `p11scope` or
`p11scope-discover` (mode `0755`), project GPL license texts, `notices/`, and
`RELEASE.json` with curated build provenance. The glibc and musl helpers
must remain separately labeled: each is dynamically linked and must match the
provider's ABI and C library. Generate and verify the notices from the actual
locked dependency graph, including the statically linked Rust crates and musl
libc. Retain license texts in the bundle even though the source export also
contains them. The packager also builds the system packages
`p11scope_0.5.0_amd64.deb` and `p11scope-0.5.0-1.x86_64.rpm` from the exact
tarball bytes (the static musl observer plus the glibc helper, which matches
the target distributions; no second build, no maintainer scripts, no file
capabilities or set-id bits); `dpkg-deb` and `rpmbuild` must be on `PATH`.
The package directory also contains the versioned source
archive, top-level `RELEASE.json` and `SHA256SUMS` (which covers the three
tarballs, the source archive, the `.deb`, the `.rpm` and `RELEASE.json`);
those metadata files accompany the six archives on GitHub.

Use `cargo-about` 0.9.2 and the official musl 1.2.5 source archive (the Rust 1.101.0 static target
builds patched musl 1.2.5; the Alpine helper links musl 1.2.5-r13). Both pins
are enforced: the notice generator accepts only `cargo-about 0.9.2` output
and the recipe-pinned musl SHA-256. Verify its SHA-256
before running the notice generator. The
example paths below are absolute; `/var/tmp/p11scope-release` was created with
mode `0700` in step 5, each output is absent, and their parent remains private:

```sh
cargo +1.101.0 install cargo-about --version 0.9.2 --locked --features cli
mkdir -m 700 /var/tmp/p11scope-release/v0.5.0-package-inputs
curl -fL https://musl.libc.org/releases/musl-1.2.5.tar.gz \
  -o /var/tmp/p11scope-release/v0.5.0-package-inputs/musl-1.2.5.tar.gz
printf '%s  %s\n' \
  a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4 \
  /var/tmp/p11scope-release/v0.5.0-package-inputs/musl-1.2.5.tar.gz | sha256sum --check
python3 -I scripts/release-notices.py \
  --cargo-about "$(command -v cargo-about)" \
  --musl-archive /var/tmp/p11scope-release/v0.5.0-package-inputs/musl-1.2.5.tar.gz \
  --output /var/tmp/p11scope-release/v0.5.0-notices
python3 -I scripts/export-source.py \
  --output /var/tmp/p11scope-release/p11scope-0.5.0-source.tar.gz
python3 -I scripts/package-release.py \
  --receipt /var/tmp/p11scope-release/v0.5.0 \
  --notices /var/tmp/p11scope-release/v0.5.0-notices \
  --source /var/tmp/p11scope-release/p11scope-0.5.0-source.tar.gz \
  --output /var/tmp/p11scope-release/v0.5.0-public-assets
```

The packager defaults to `--capture-mode full`; pass `--capture-mode p0` to
stamp P0 provenance for a P0 receipt. The attached schema-v1 source export
contains the committed source and the two
exact pinned Aya archives (aya 0.14.0 and aya-obj 0.3.0, recipe revision p2).
It still needs network access or a populated Cargo
cache for the remaining locked dependencies; do not describe it as a full offline
export. A separately assembled full offline export is documented in
[docs/build-offline.md](docs/build-offline.md). GitHub's automatic source
archive lacks even the two embedded Aya archives.

Verify `SHA256SUMS` against the three versioned `.tar.gz` observer/helper
assets, the versioned source archive, the `.deb`, the `.rpm`, and top-level
`RELEASE.json`:

```sh
(cd /var/tmp/p11scope-release/v0.5.0-public-assets && sha256sum --check SHA256SUMS)
```

Extract each archive into a fresh private
directory and inspect its exact member set, modes, executable version,
license notices and provenance. For the musl dynamic helper, use a compatible
musl host or container for its executable smoke; inspecting the archive is
still required on the build host. Then run the recipient journey from the
extracted bytes, not from `PATH`: the clean-context checklist is
[tests/fixtures/t11-package-acceptance/package-recipient-checklist.md](tests/fixtures/t11-package-acceptance/package-recipient-checklist.md)
(ledger and provenance, per-archive extract, executable smoke, installed
journeys, refusal twins, source recipient). The automated checks pin the same
journey:

```sh
python3 -I tests/python/test_release_recipient.py -v
python3 -I tests/fixtures/u6-installed-drive.py --self-test --journey ledger
python3 -I tests/fixtures/u6-installed-drive.py --dry-run --journey ledger \
  --binary <extracted-observer-dir>/p11scope
```

The first proves the journey executes the selected candidate binary (exact
path and digest; a decoy earlier in `PATH` stays unexecuted). The U6 driver
covers the ledger and named-trace installed journeys: `--self-test` runs the
synthetic twin red-green without capture (named-trace self-test needs
`--binary` for its offline diff twin), `--dry-run` validates the installed
wiring for an explicit `--binary` without capturing, and live mode (default)
runs the cells and fails closed. Test the source archive as a recipient with
network access and the pinned toolchains; its included Aya archives should
reconstruct without downloading them. For example, from the repository root:

```sh
source_recipient=$(mktemp -d /var/tmp/p11scope-source-recipient.XXXXXX)
tar --same-permissions --no-same-owner -xzf \
  /var/tmp/p11scope-release/p11scope-0.5.0-source.tar.gz \
  -C "$source_recipient"
(
  cd "$source_recipient/p11scope-source"
  python3 -I scripts/prepare-dependencies.py --offline
  mise exec -- ./scripts/cargo.sh +1.101.0 build --locked --release \
    --target x86_64-unknown-linux-musl --bin p11scope
  # P0 variant: add --no-default-features --features stub-object-attributes
)
```

The `--offline` flag above applies only to reconstructing the two embedded
Aya archives; the Cargo build may fetch the remaining locked dependencies.
Record commands and outcomes before claiming any recipient build passed.

## 7. Tag

On the commit to tag: the candidate from steps 3–6, or under REL-1 the
`main` join commit
`git commit-tree <candidate>^{tree} -p main -p <candidate>`:

1. Check that the tag commit's tree equals the `tree` fact in the receipt's
   `facts.log` and the source export's recorded tree, that the packaged
   `head` is an ancestor of the tag commit, that the green CI run from
   step 3 passed on the packaged `head` SHA, and that `gate-full` of
   `privileged-tests` is green on that SHA. Verify the package bundles
   contain the binaries from that receipt and that `SHA256SUMS` matches
   the files to upload.
2. Create an annotated (optionally signed) tag and push `main` and the tag:

   ```sh
   git tag -a v0.5.0 <tag-commit> -m 'p11scope v0.5.0'    # or -s to sign
   git push origin main v0.5.0
   ```

3. Create the GitHub release with every file named in `SHA256SUMS`
   (the four versioned `.tar.gz` assets, the `.deb`, the `.rpm` and
   `RELEASE.json`), plus `SHA256SUMS` itself. Keep the release body short — a human
   front page, not the qualification record. Shape (the
   [v0.7.0 draft](docs/releases/v0.7.0.md) is the current example): version +
   publication date; up to 8 highlight bullets in plain words; known issues
   as one link to the changelog entry (at most 3 bullets for
   release-blocking surprises); install lines (assets, checksum verify,
   container note); then links to the full changelog entry, the docs, and
   the verification record. Long qualification facts — exact tag commit,
   hosted CI run URLs and job results, toolchain versions, local receipt
   digest and checker summary, artifact hashes, exact kernels, lanes and
   binaries — go into `docs/releases/<version>.md` (committed on `main`
   once known, like the CHANGELOG qualification row; the body links to
   it), not into the body. Keep candidate-only results explicitly
   historical. Check the uploaded assets and notes after publication.
4. Publish the container image: publishing the release triggers
   `container-publish` (release `published`, plus a tag-gated manual
   dispatch for retries; this repository only), which downloads the musl
   tarball, `SHA256SUMS` and `RELEASE.json` for the tag, verifies the
   tarball and `RELEASE.json` lines explicitly, and asserts the
   `RELEASE.json` tree against the tag commit's tree, the head as an
   ancestor of the tag commit, and the version against the tag, binds the
   packaged head to that tree, and refuses absolute or parent-climbing
   tarball members, then builds `p11scope-observer:preview` from the
   verified tarball with
   `deploy/Dockerfile.observer-release` (`--network=none`), smokes it
   (`--version` matched to the tag, `doctor`, `inventory --system`) and
   proves capture on the built bytes with the permanent cell. On a final
   `vX.Y.Z` tag only it publishes `ghcr.io/mingulov/p11scope:<X.Y.Z>`
   (and `:latest` only when the tag is the newest stable); prerelease
   tags build, smoke and prove the registry login without publishing;
   any other `v*` tag fails closed. A prerelease rehearsal needs a
   GitHub prerelease carrying the full assets (the job downloads the
   release); keep the Cargo version at `X.Y.Z` for RCs so the version
   check passes. If the run fails transiently, use
   "Re-run failed jobs" on the same run (when the push job is the one
   that failed it reuses the same tarball and image ID; a failed build
   rebuilds); do not re-dispatch, which would rebuild different bytes
   and can overwrite the tag with a new digest. A re-push to an existing
   version tag is refused, as is any registry probe that fails for a
   reason other than "not found". After a partial push (the version tag
   exists but `:latest` or the receipt is missing), compare the existing
   tag's digest with the digest the failed attempt logged (the
   `<X.Y.Z>: digest: sha256:...` line from `docker push`, or the build step's image ID):
   if they match, finish `:latest` registry-side with a maintainer login
   holding `write:packages`:
   `docker buildx imagetools create --prefer-index=false
   -t ghcr.io/mingulov/p11scope:latest
   ghcr.io/mingulov/p11scope:<X.Y.Z>`, then check that
   `docker buildx imagetools inspect --format '{{.Manifest.Digest}}'
   ghcr.io/mingulov/p11scope:latest` equals the version digest; otherwise
   delete the GHCR package version first, then re-run: deleting the package
   version removes every tag on that digest. The registry-side copy
   produces no receipt, so record its digest by hand. Record the run URL
   and the image digest from the push receipt. The package is public and
   linked to
   `mingulov/p11scope` since 2026-11-08; confirm visibility at each
   release with the anonymous clean-client pull below (the controller
   deletes the `0.7.0-test.*` versions only after the real 0.7.0 push),
   plus the `docker run` recipe in [deploy/README.md](deploy/README.md):
   ```sh
   DOCKER_CONFIG=$(mktemp -d) docker pull ghcr.io/mingulov/p11scope:<X.Y.Z>
   ```
   That push makes live the DaemonSet default retargeted to this tag in
   step 1.

## After the tag

- Record concise source, CI, package and qualification results and unresolved
  limits. Retain private builder inputs and logs while active work needs them;
  preserve the licenses, notices and public provenance distributed with assets.
- Start the next `## [Unreleased]` section in `CHANGELOG.md` only when the
  next change lands.
