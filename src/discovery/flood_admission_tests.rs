//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Controller addendum test (d): privileged `--system` flood cell.
//!
//! A short `--system` profile floods SIGKILL children (256 MiB paced
//! mappers with a per-minute K signature, SIGKILLed near scan time)
//! plus a zero-call dlopen churn loop against an isolated provider
//! copy, with a zero-call anchor mapped pre-capture and held to the
//! end. The profile must count every driven call exactly, with no
//! spurious calls, no event loss, no ambiguity rows, and every slot
//! active; the K signature attributes any stall to its minute (an
//! exact prefix plus a missing suffix is the stall shape). On the
//! pre-fix code the flood retires the proven slots mid-capture
//! (ambiguous identity, zero active slots) and late windows go
//! missing; on the fixed code counting continues for the whole
//! capture. Sized from the flood repro at 1/4 the mapper bytes so six
//! concurrent children fit a small runner.
//!
//! Per-window oracle: the profile carries aggregate per-endpoint
//! totals with no timestamps, so a missing call in one window could
//! cancel an extra call in another under a totals-only check. Each
//! window (minute) therefore drives a window-exclusive call mix —
//! mix 0 rounds call GetInfo plus a slot list, mix 1 rounds call
//! GetSlotInfo, mix 2 rounds call GetTokenInfo, cycling by
//! `(K - 10) % 3` — and the oracle asserts each mix's observed
//! endpoint totals against the driver ledger for those windows. For
//! captures under ~3 minutes each mix is exactly one window, so the
//! check is per-window exact; longer captures alias same-mix
//! windows 3 minutes apart (documented residual: per-child-once
//! setup calls also span windows by construction).
//!
//! Split-domain shape: half the children map the provider through a
//! bind-mounted alias path, so the same file is observed through two
//! mount views (distinct mount IDs, one kernel file) even on
//! single-domain filesystems — the addendum-(d) ext4 shape. The two
//! raws merge by same-open-file proof on the fixed code (no
//! ambiguity); the pre-fix teardown races reject the group. The
//! profile joins counts by sha256 across both paths. RED on the old
//! code needs a privileged run (hosted CI runs this cell); the
//! oracle's discrimination itself is pinned unprivileged below by
//! the cancellation twins.
//!
//! Tuning (no rebuild needed): `P11SCOPE_FLOOD_DUR_S` (capture seconds,
//! default 120), `P11SCOPE_FLOOD_NWAY` (concurrent children, default
//! 6), `P11SCOPE_FLOOD_HOLD_MS` (hold before SIGKILL, default 200),
//! `P11SCOPE_FLOOD_CHURN_US` (churn sleep microseconds, default 100),
//! `P11SCOPE_FLOOD_EXT4_LOOP=1` (the provider copy lives on a private
//! ext4 loop mount while the bind alias stays in the cell dir, so the
//! alias is a cross-filesystem bind that reproduces the ext4 domain
//! split; needs root with `mkfs.ext4` and `mount`, like the v072
//! regress-071 cell d vehicle this reuses).
//! The observer is `P11SCOPE_E2E_OBSERVER` or the `p11scope` sibling of
//! this test binary's directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
include!("flood_admission_tests/part_001.rs");
include!("flood_admission_tests/part_002.rs");
