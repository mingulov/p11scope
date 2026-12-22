//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// True when a scan's pins filed the handle-exhaustion wait gap (fix6
/// A3): at least one library open waits for the next tick, so the view
/// must defer whole instead of admitting partially. Matches the fixed
/// wait subject only; ordinary per-path skips never defer.
pub(super) fn scan_pins_waited(skips: &[Skipped]) -> bool {
    skips
        .iter()
        .any(|skip| skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT)
}

/// True when a scan's pins waited ONLY for the pre-emptive reserve stop
/// (view-collapse fix7 F1): every wait gap carries the not-attempted
/// detail, so no open ever failed — the guard tripped first. The
/// admission loops file the reserve tail then; any real
/// open-exhaustion wait (fix6 A3) keeps the fd-table-exhausted tail.
/// Ordinary per-path skips are ignored, like in [`scan_pins_waited`].
pub(super) fn scan_pins_waited_only_for_reserve(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_RESERVE_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}

/// True when a pin result waited for the library-handle budget: at
/// least one pin stopped before the cap. Presence, not exclusivity —
/// a budget wait means the pin set is incomplete however else it
/// skipped, so the caller defers whole rather than applying partial.
/// Live tails and refresh paths restore on this; admission loops keep
/// the tail-selecting `only` variants below.
pub(super) fn pins_waited_for_handles_budget(skips: &[Skipped]) -> bool {
    skips.iter().any(|skip| {
        skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
            && skip
                .reason
                .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
    })
}

/// True when a scan's pins waited ONLY for the pre-emptive
/// library-handle budget stop (view-collapse fix8 F2): every wait gap
/// carries the not-attempted budget detail, so the cap tripped first
/// and no open ever failed for it. The admission loops file the
/// budget tail then; any real open-exhaustion wait (fix6 A3) keeps
/// the fd-table-exhausted tail. Ordinary per-path skips are ignored,
/// like in [`scan_pins_waited`].
pub(super) fn scan_pins_waited_only_for_budget(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}
