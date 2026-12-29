<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov -->
# Install

p11scope v0.4.0 was an [intermediate source tag](https://github.com/mingulov/p11scope/tree/v0.4.0)
with no binary bundles. v0.5.0 was published on 2026-10-29
([release tag](https://github.com/mingulov/p11scope/releases/tag/v0.5.0)).
The [v0.6.0 release](https://github.com/mingulov/p11scope/releases/tag/v0.6.0)
provides the bundle set below, and the v0.7.x releases provide the same set:
a static x86-64 Linux observer bundle, optional glibc and musl discovery
helper bundles, DEB and RPM system packages, and a source export. The examples below install **v0.8.3**;
the 0.8.3 files are listed under the v0.8.3 release on the
[Releases page](https://github.com/mingulov/p11scope/releases).
Download `SHA256SUMS` with the bundle you
choose. The release also provides `RELEASE.json` with curated provenance;
each bundle contains its license notices and a copy of that record.
Every release file carries a GitHub build-provenance attestation, and
so does the container image.
Older bundles remain under their release tags. To build current source
instead, see [Build locally from source](#build-locally-from-source).
GitHub's automatic source archive still needs the dependency inputs
described below (Building from source).

| Bundle | Use |
| --- | --- |
| `p11scope-0.8.3-x86_64-linux-musl.tar.gz` | Static observer, with the eBPF object embedded; needed for capture. |
| `p11scope-discover-0.8.3-x86_64-linux-gnu.tar.gz` | Optional helper for 64-bit glibc providers. |
| `p11scope-discover-0.8.3-x86_64-linux-musl.tar.gz` | Optional helper for 64-bit musl providers. |
| `p11scope_0.8.3_amd64.deb` | System package for Debian/Ubuntu: observer plus glibc helper. |
| `p11scope-0.8.3-1.x86_64.rpm` | System package for Fedora/RHEL: observer plus glibc helper. |

For example, download the observer and `SHA256SUMS` into a private directory,
then verify the archive before extraction:

```sh
download_dir=$(mktemp -d /var/tmp/p11scope-install.XXXXXX)
cd "$download_dir"
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/p11scope-0.8.3-x86_64-linux-musl.tar.gz
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf p11scope-0.8.3-x86_64-linux-musl.tar.gz
sudo install -m 0755 p11scope-0.8.3-x86_64-linux-musl/p11scope /usr/local/bin/p11scope
p11scope --version
sudo p11scope doctor
```

Keep the extracted bundle with its licenses, notices and `RELEASE.json` as
the record of the binary you installed.

### System packages (DEB/RPM)

The system packages install the same static observer binary plus the glibc
discovery helper (same bytes as the tarballs, no rebuild) to `/usr/bin`,
with licenses and provenance under `/usr/share/doc/p11scope`. They carry
no file capabilities, set-id bits, services or maintainer scripts. The musl
helper stays tarball-only for musl systems. The packages are
install-tested on Ubuntu 26.04 and Fedora 44. The bundled helper needs
glibc 2.34 or newer, so it does not run on older distributions. Download
the package and
`SHA256SUMS`, verify the checksum and the build attestation, then install
the file (Debian/Ubuntu shown; Fedora/RHEL uses `dnf install` with the
`.rpm` file). Switching to packages: remove a tarball-installed
`/usr/local/bin/p11scope` first, or the old binary keeps shadowing the
packaged `/usr/bin/p11scope` on `PATH`:

```sh
download_dir=$(mktemp -d /var/tmp/p11scope-install.XXXXXX)
cd "$download_dir"
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/p11scope_0.8.3_amd64.deb
curl -fLO https://github.com/mingulov/p11scope/releases/download/v0.8.3/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify p11scope_0.8.3_amd64.deb --repo mingulov/p11scope
sudo apt install ./p11scope_0.8.3_amd64.deb
p11scope --version
sudo p11scope doctor
p11scope-discover --version
```

On Fedora/RHEL, replace the download with
`p11scope-0.8.3-1.x86_64.rpm`, verify it with
`gh attestation verify p11scope-0.8.3-1.x86_64.rpm --repo mingulov/p11scope`,
and install with `sudo dnf install ./p11scope-0.8.3-1.x86_64.rpm`.

To use attested semantic capture, download and verify the helper bundle for
the provider's C library, then extract and install its `p11scope-discover`
executable in the same way. Run `p11scope-discover --version` and the helper
itself as an ordinary user; never give it file capabilities or a set-id bit.
The observer needs Linux x86-64 and the kernel and privilege requirements
below. The helper needs the matching provider ABI and libc; a 32-bit provider
requires a separately built 32-bit helper.

The v0.8.3 release also includes `p11scope-0.8.3-source.tar.gz`. It contains the
committed source and the two pinned Aya archives needed to reconstruct the
local patches. Building it still needs network access for the remaining
locked Cargo dependencies, plus the Rust/BPF and host build tools described
above. The [offline build guide](build-offline.md) describes an optional
full export assembled separately.

### Container image

The release publishes `ghcr.io/mingulov/p11scope:0.8.3` (plus `:latest`
when 0.8.3 is the newest stable). One build-provenance attestation covers
the pushed digest, so both tags verify with one command:

```sh
gh attestation verify oci://ghcr.io/mingulov/p11scope:0.8.3 -R mingulov/p11scope
```

Run `doctor` through it with the narrow five-capability set and `LEASE`
([what for](known-limitations.md#ki-60)) (Docker
24+ needs no seccomp flag; older engines use the vendored [seccomp
profile](../deploy/seccomp-p11scope.json)):

```sh
docker run --rm --pid=host --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --cap-add LEASE -v /sys/fs/cgroup:/sys/fs/cgroup:ro ghcr.io/mingulov/p11scope:latest doctor
```

On AppArmor hosts add `--security-opt apparmor=unconfined` (or load
the `p11scope-observer` profile; see the [deployment
notes](../deploy/README.md)). The [demos](demo/README.md) have the
full copy-paste commands and the measured numbers.

Alternative: `--cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add
DAC_READ_SEARCH` in place of the `--cap-drop ALL` and six
`--cap-add` flags above.
`CAP_SYS_ADMIN` grants very broad power — close to full root (mounts,
namespaces, many kernel admin operations) — so use it only when
needed. What it adds for p11scope is file learning (fanotify): it
catches a short-lived process's first load of a new provider file;
without it that case is a named gap in the report. On Docker older
than 24, whose default seccomp allows `bpf()` only with
`CAP_SYS_ADMIN`, it is also the way to run without the seccomp file.

### Rootless containers

A rootless container (rootless Docker/Podman, or any container in a
non-initial user namespace) runs p11scope but captures nothing: BPF
and uprobes need capabilities in the host user namespace, and no
grant inside the container's namespace counts. `doctor` reports the
cause in one line (per-check FAIL rows grouped beneath it, full
detail with `-v`), and `profile`, `trace`, `inventory` and `run`
refuse with the same cause. Only `inventory` and `inspect` scans of
same-namespace processes work, partial with named gaps. p11scope needs
the host user namespace: it runs on the host, or with the
five-capability rootful command above; see [Rootless
containers](../deploy/README.md#rootless-containers) for the working
setups and the planned BPF-token capture.

### Verify a download

In the folder with the downloaded release assets, check the checksums
first, then the build provenance of each file you install:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify p11scope-0.8.3-x86_64-linux-musl.tar.gz --repo mingulov/p11scope
```

`gh` must be logged in first (`gh auth login`). A passing attestation
check is quiet: exit 0 means the file is covered. Add `--format json`
to see the details, or pin the expected builder for a stricter check:

```sh
gh attestation verify p11scope-0.8.3-x86_64-linux-musl.tar.gz --repo mingulov/p11scope \
  --signer-workflow mingulov/p11scope/.github/workflows/package-preview.yml
```

Verify the container image the same way, by tag or pinned by digest:

```sh
gh attestation verify oci://ghcr.io/mingulov/p11scope:0.8.3 --repo mingulov/p11scope
docker buildx imagetools inspect ghcr.io/mingulov/p11scope:0.8.3 --format '{{.Manifest.Digest}}'
gh attestation verify oci://ghcr.io/mingulov/p11scope@sha256:<digest> --repo mingulov/p11scope
```

(After a pull, `docker inspect --format '{{index .RepoDigests 0}}'
ghcr.io/mingulov/p11scope:0.8.3` prints the same digest.)

One surprise to know: the v0.7.0 file attestations name the build
branch `refs/heads/tmp/ci/v070/rel-cand` — the release build ran on
that branch, not on the tag — while the image attestation names
`refs/tags/v0.7.0`. Both are expected. The recorded v0.7.0 hashes and
digests live in the [v0.7.0 verification record](releases/v0.7.0.md#verification-record).

### Uninstall

The packages install only files (no services, set-id bits or file
capabilities), so removing the package leaves nothing behind except
rescued reports in the recovery directory (see below):

```sh
sudo apt remove p11scope  # DEB (Debian/Ubuntu)
sudo dnf remove p11scope  # RPM (Fedora/RHEL)
```

A tarball install is the files you copied (`p11scope-discover` only if you
installed the helper); file capabilities live on the binary and vanish
with it:

```sh
sudo rm -f /usr/local/bin/p11scope /usr/local/bin/p11scope-discover
```

Remove a pulled observer image with:

```sh
docker rmi ghcr.io/mingulov/p11scope:0.8.3
```

The observer keeps no configuration or state files. Finished `-o`
reports rescued from a failed destination stay behind in the per-user
recovery directory (`/var/tmp/p11scope-recovered-<euid>/`); remove it
yourself when you no longer need those reports. Delete any `-o`
reports and `--event-log` files you wrote yourself.

### Build locally from source

`cargo install` is not supported: the root manifest patches two crates whose
trees `scripts/prepare-dependencies.py` generates. The official artifacts are
built and verified by `scripts/build-release.sh` (see
[RELEASING.md](../RELEASING.md)); the commands below are local build examples.

These commands describe current source. The published `v0.4.0` tag keeps
its own Rust 1.98.1 pin; rebuild it with the instructions from that tag.
The P0 configuration needs `--features stub-object-attributes` as well as
`--no-default-features`. Omitting that feature selects FULL;
`--no-default-features` alone does not disable object-attribute capture.
The official builder defaults to FULL; the observer example below selects P0.

**Build prerequisites** (x86-64 Linux; Ubuntu package names): the pinned
toolchains from [development setup](development.md). The scripts select
the stable toolchain as `+1.101.0`, and the static observer needs its musl
target:

```sh
sudo apt-get install -y build-essential clang-18 llvm python3 git
rustup toolchain install 1.101.0 --profile minimal
rustup target add --toolchain 1.101.0 x86_64-unknown-linux-musl
rustup toolchain install nightly-2026-05-20 --profile minimal --component rust-src
cargo +1.101.0 install bpf-linker --version 0.10.4 --locked
```

**Observer (`p11scope`).** A static musl binary with the BPF object embedded;
it never loads a provider, so one binary serves supported x86-64 Linux hosts:

```sh
RUSTFLAGS='-C target-feature=+crt-static' ./scripts/cargo.sh +1.101.0 build \
  --locked --release --no-default-features \
  --features stub-object-attributes \
  --target x86_64-unknown-linux-musl --bin p11scope
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/p11scope /usr/local/bin/
```

**Optional helper (`p11scope-discover`).** Needed only for
[attested semantic capture](usage.md#attested-semantic-capture). It loads
the provider with `dlopen`, so it is dynamically linked and must match the
provider's C library: build it on (or in a container of) a glibc system for
glibc providers, and on a musl system such as Alpine for musl providers.
The musl build needs `libgcc_s.so.1` at run time; on Alpine install it
with `apk add libgcc`.

```sh
./scripts/cargo.sh +1.101.0 build --locked --release -p p11scope-discover
sudo install -m 0755 target/release/p11scope-discover /usr/local/bin/
```

The helper runs as an unprivileged identity with capabilities cleared. An
elevated invocation also clears supplementary groups before changing IDs;
an ordinary invocation can retain the user's non-root groups. This is not a
seccomp or Landlock sandbox: library
constructors and discovery exports execute with the helper user's access.
Use it only with provider code you trust to run as that user. The observer
does not launch it automatically. Never give it capabilities or a set-id bit.

**Kernel and privileges.** Live capture requires a Multi-capable Linux x86-64
host (normally 6.6+ or a working backport), BTF (`/sys/kernel/btf/vmlinux`) and
root or the minimal capability set below: five file capabilities, no
`CAP_SYS_ADMIN` at any `perf_event_paranoid` on the default lane (measured at
paranoid 3 and 4; `CAP_BPF`+`CAP_PERFMON` alone cover only the static probes of
an unconfined `--pid` target, and only an explicit `--attach-backend singles`
fallback still needs `CAP_SYS_ADMIN` on restrictive hosts —
[roles and measured matrix](usage.md#privileges-per-environment)):

```sh
sudo setcap 'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' \
  /usr/local/bin/p11scope
```

Add `cap_lease` to the list to protect programs also when somebody writes into a
library file during a capture ([KI-60](known-limitations.md#ki-60)).

[Run without sudo](usage.md#run-without-sudo) adds the group hardening, the
service unit, and the re-grant-after-upgrade rule.

Anyone who can execute a capability-carrying observer can observe other
users' processes, so restrict who may execute it (for example, a dedicated
group and mode `0750`).

**Check the install:**

```sh
p11scope --version
sudo p11scope doctor
```

If you installed the optional helper, also run
`p11scope-discover --version` as your normal user.

## Building from source

The root manifest selects two patched crates reconstructed from
`third-party/sources.json`; their generated trees are intentionally absent from
Git. Mise selects the project's Rust 1.101.0 toolchain, and `scripts/cargo.sh`
prepares the generated sources before executing Cargo:

```sh
mise install
mise exec -- ./scripts/cargo.sh +1.101.0 build --locked
```

The release compiler is defined by `.release-rust-version` (currently 1.101.0).
CI and build scripts read that pin; `mise.toml` and host manifest floors stay
in sync with it. It is the supported host compiler, with no older MSRV, and
is updated when new stable Rust releases ship.

Preparation downloads only the recipe-pinned crates.io archives and verifies
their hashes, ordered patches, final tree hashes, and receipts. For an offline
or frozen build, place the exact archives (`aya-0.14.0.crate` and
`aya-obj-0.3.0.crate`, per `third-party/sources.json`) in
`third-party/archives/` first; then
`python3 -I scripts/prepare-dependencies.py --archive-dir DIRECTORY`, then
use `mise exec -- ./scripts/cargo.sh +1.101.0 build --locked --offline`. An
ordinary fresh checkout therefore needs archive access. A plain Git checkout
or GitHub's automatic source archive excludes the generated trees, receipts
and local archive cache. All locked registry packages (including the
[pkcs11-components](https://github.com/mingulov/pkcs11-components/) crates
`pkcs11-types`/`pkcs11-module` 0.2.4) are separate Cargo inputs and
must already be cached for an offline build from that checkout. The published
source export embeds the two exact pinned Aya archives, but fetching the
remaining locked Cargo dependencies requires network access or a populated
cache. A separate full offline export can embed the complete dependency
payload; see below.

For a self-contained full source export and its fixed unprivileged recipient
bootstrap, use Python >=3.11, or Python 3.10 with the distro `python3-tomli`
package installed and verified before disconnection; see [the offline build
guide](build-offline.md).

See [development setup](development.md) for the Ubuntu 26.04 primary-host
packages, pinned Rust/BPF tools, and canonical checks. Ubuntu 26.04 is a
development host choice, not a product runtime dependency. The command above
is a debug build of every binary; [Install](#install) describes the release
assets and local release-mode builds.

## Manifests from debug information

On a machine that has a library and its debug information, but where p11scope
should not be installed, `scripts/p11scope-manifest.py` (one Python file, only
reads) writes a manifest to use with `--manifest` on the observed machine:

```bash
python3 -I -S p11scope-manifest.py -o libfoo.json ./libfoo.so:/usr/lib/libfoo.so
```

See [usage](usage.md#getter-only-manifests-providers-linked-into-a-program).
