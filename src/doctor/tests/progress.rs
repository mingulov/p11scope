//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (progress).
use super::*;

/// Off a terminal (pipes, files, scripts) and under `--quiet` the
/// progress seam stays silent: no new stderr bytes for machines.
#[test]
fn doctor_progress_stays_silent_off_terminal_or_quiet() {
    for (is_terminal, quiet) in [(false, false), (true, true), (false, true)] {
        let progress = DoctorProgress::for_state(is_terminal, quiet);
        for phase in [
            DoctorPhase::Host,
            DoctorPhase::BpfSelfProbe,
            DoctorPhase::UretprobeConfinement,
            DoctorPhase::AttachPreflight,
            DoctorPhase::InventoryPreflight,
            DoctorPhase::Target,
            DoctorPhase::CounterModes,
        ] {
            assert_eq!(
                progress.phase_line(phase),
                None,
                "terminal={is_terminal} quiet={quiet} phase={phase:?} must stay silent",
            );
        }
    }
}
