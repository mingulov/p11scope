//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The substituted H0 I/O of a test lane and the seams posed beside it.
//! Test builds only.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct Substitute {
        /// Tests-only substituted H0 I/O (see [`LaneTestIo`]): installed
        /// by tests that drive the production finalize path without a
        /// live Session.
        test_io: Option<Box<dyn LaneTestIo>>,
        /// Tests-only stop/finish state beside `test_io`, mirroring the
        /// live lane's gate: regular ticks refuse once stopping.
        test_gated: bool,
        test_finished: bool,
        /// Tests-only retained-frame answer, checked first by
        /// `has_joint_frame` (mirrors `test_finished`).
        test_joint_frame: bool,
        /// Tests-only joint-machine answer, checked first by
        /// `has_joint_machine`: substituted lanes carry no live
        /// machine, so the seam marks Joint lanes joint. Independent
        /// of the frame: a drained seal (frame clear) stays joint,
        /// exactly like a live machine past its finish.
        test_joint_machine: bool,
        /// Tests-only linked-journal answer for the linked live-discovery
        /// pump: substituted lanes carry no live Session to derive linkage
        /// from, so the seam marks linked lanes linked. Independent of the
        /// machine: the pump requires both (§6.06).
        test_joint_linked: bool,
        /// Tests-only pre-machine Finish refusal seam: when set, the lane's
        /// machine wrapper refuses before the machine runs, so the lane flag
        /// path is exercised without a live Session.
        inject_pre_machine: bool,
        /// Tests-only lane-shell drop spy: bumped when the shell drops.
        /// Cells proving "the lane is kept" watch this, not the I/O:
        /// a take legitimately releases the substituted I/O (production
        /// drops the live capture the same way) while keeping the shell.
        drop_spy: Option<Rc<Cell<usize>>>,
        recorded_gaps: Vec<PhysicalSemanticGap>,
        scripted_barrier: Option<u64>,
        fail_next_cut: bool,
        /// The conversion barrier the finalizer last carried into queued
        /// calls (the cut floor plus this batch's own negatives): tests
        /// assert the fence queued calls met without forging H0 outcomes.
        last_conversion_barrier: Option<u64>,
        /// Tests-only reseed wiring log: every image the Joint machine
        /// sent for reseed re-arm, in order, including on a shell lane
        /// (which re-arms nothing). The machine twin asserts the drain
        /// wiring without forging a live capture.
        reseed_rearm_calls: Vec<ImageIdentity>,
    }
}
