//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Posed counts the stop readers answer for a lane without a live Session.
//! Test builds only.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct ScriptedCounts {
        /// Tests-only live-derived lifetime counts for the honest stop
        /// disclosure: substituted lanes carry no live Session, so the
        /// stop readers below would report zeros without this. Shed
        /// stays lane-level and real (`note_shed_calls`).
        scripted_stop_counts: Option<ScriptedStopCounts>,
        /// Tests-only posed retained-decoder total: the release
        /// snapshot and tail fallback run without a live drain.
        scripted_decoder_malformed: Option<Option<u64>>,
        /// Tests-only posed router tally of retry arms refused at the
        /// cap: substituted lanes carry no live capture, so the stop
        /// drain would read zero without this.
        scripted_retry_unarmed: u64,
        /// The live lane's refusal counting, mirrored for substituted
        /// refreshes through the same ledger.
        scan: ScanLedger,
    }
}
