//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Native home of the Joint state×event cells for the owned-detach
//! states J14–J16 (§8.7): J14 `OwnedProducerDetach::Pending`, J15
//! detach Unproved, J16 detach Complete with completion minted, each
//! against the nine events other than retire_own.
//!
//! Each event is applied as its native effect only: additional `poll`
//! calls for stop, deadline, cancel, capture_error and sink_failure;
//! no native call for promote and replace_foreign; and
//! `ExitRetention::hold` of the detach owner for the typed-exit (T)
//! cells, after which nothing is joined and no completion mints. The
//! B (promotion admission), H (held-install reclaim) and retire
//! aspects are driver/lane-owned; these cells prove the detach side
//! they leave behind: preservation under zero native calls.
include!("joint_cells_native_tests/part_001.rs");
include!("joint_cells_native_tests/part_002.rs");
