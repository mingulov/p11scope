//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Keys handled in one service tick, at most (a paste cannot hold a tick).
pub(super) const KEYS_PER_TICK: usize = 64;

/// What the dashboard's display did over a run (C5.3): the frame
/// handoff, the terminal writer's account, and the service ticks the
/// loop gave it. `longest_gap` is the longest time between two
/// consecutive ticks with no pass between them (what the display and the
/// ticks themselves cost); `longest_pass_gap` the longest stretch across
/// a pass (from the takeover to the first tick, between the ticks around
/// a pass, or from the last tick to the stop), which also carries the
/// pass's own work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DisplayAccount {
    pub offered: u64,
    pub consumed: u64,
    pub superseded: u64,
    pub terminal: TerminalAccount,
    pub ticks: u64,
    pub longest_gap: Duration,
    pub longest_pass_gap: Duration,
    pub stderr: StderrAccount,
    /// Closing stderr lines the real stderr did not take within their
    /// budget (or that had no stderr to go to).
    pub notices_shed: u64,
}

/// What became of the stderr lines of a dashboard run (C5.3, review M1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StderrAccount {
    pub route: StderrRoute,
    /// Captured lines and pass warnings replayed at the restore.
    pub replayed: u64,
    /// Captured lines and pass warnings dropped before the replay (the
    /// capture's reader and the replay keep the newest lines only).
    pub dropped: u64,
    /// The capture's reader had not drained the pipe within its wait.
    pub undrained: bool,
    /// Putting the saved stderr back failed.
    pub restore_failed: bool,
    /// Log lines mirrored to a stderr that is not the terminal.
    pub mirrored: u64,
    /// Log lines the mirror shed: that stderr did not take them in time.
    pub mirror_shed: u64,
}

/// Captured lines and pass warnings the replay keeps, at most (the newest;
/// older ones are counted).
pub(super) const REPLAY_LINES_MAX: usize = 256;

/// What mirroring the log lines may wait on a stderr that stopped reading,
/// per pass; past it the pass's further lines are shed (counted).
pub(super) const MIRROR_PASS_BUDGET: Duration = Duration::from_millis(5);

/// How long the restore retried after the report may wait for a terminal
/// that shed the first one ([`Display::retry_restore`]); a second signal
/// exits sooner.
pub(crate) const RESTORE_RETRY_BUDGET: Duration = Duration::from_secs(5);

/// The closing stderr lines' shared budget ([`Notices`]).
pub(crate) const NOTICE_BUDGET: Duration = Duration::from_secs(1);
