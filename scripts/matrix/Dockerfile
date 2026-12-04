# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Shared base image for the Docker rows of the Phase 4 environment matrix
# (verify-docker.sh, verify-shared-layer.sh). Host-built (dynamic)
# p11scope-discover and the harness binary need at most GLIBC_2.34 (measured
# with objdump -T on the host build) and Ubuntu 24.04 supplies 2.39, so they
# can be bind-mounted straight in and run unmodified. The build host is now
# Ubuntu 26.04 (glibc 2.43); the floor that matters is the binary's own
# requirement, not the host's glibc, so the bind-mount design still holds
# -- no cross-container build step needed here (contrast
# scripts/verify-discover-containers.sh, which targets a *different* glibc
# and musl on purpose).
# Exact linux/amd64 manifest selected by the retained ubuntu:noble-20260810
# index.
FROM ubuntu:noble-20260810@sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316
# This is a test image, never shipped: it installs the current noble softhsm2
# from the image's own live sources (archive.ubuntu.com noble, noble-updates,
# noble-backports; security.ubuntu.com noble-security), not the 20260810
# snapshot. snapshot.ubuntu.com was failing on 2026-12-04 (503s), and the
# matrix rows need a working SoftHSM2, not exact versions. Every fetch carries
# retry/timeout hardening, so one slow fetch does not fail the build.
RUN apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update \
    && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends softhsm2 \
    && rm -rf /var/lib/apt/lists/*
ENV SOFTHSM2_CONF=/matrix/softhsm2.conf
RUN mkdir -p /matrix/tokens \
    && printf 'directories.tokendir = /matrix/tokens\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' \
       > /matrix/softhsm2.conf \
    && softhsm2-util --init-token --free --label matrix --so-pin 1234 --pin 1234
CMD ["sleep", "infinity"]
