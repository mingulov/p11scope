//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scripted answers of the joint machine for a lane without one, and what
//! the lane was asked. Test builds only.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct JointScript {
        /// Tests-only scripted pump drain: when set, the substituted pump
        /// arm returns this many records instead of zero, so the driver's
        /// shared-budget spend is observable without a live Session.
        scripted_pump_drained: Option<usize>,
        /// Tests-only pump fault: when set, the substituted pump arm
        /// refuses `Unavailable` after touching the owner seam, mirroring
        /// a live transport fault that sets the sticky capture status.
        scripted_pump_fault: bool,
        /// Tests-only pump work log: every linked pump call records its
        /// `work` here, including zero-work calls that service nothing.
        pump_work_seen: Vec<usize>,
        /// Tests-only machine budget log: the driver-hook machine service
        /// records the shared budget's remaining actions at entry.
        service_budget_seen: Vec<usize>,
        /// Tests-only hook order log: the pump records `"pump"` and the
        /// driver-hook machine service records `"machine"`, pinning the
        /// R1 pump-first order.
        hook_order: Vec<&'static str>,
        /// Tests-only scripted machine spend: when set, the driver-hook
        /// machine service spends this many shared-budget actions instead
        /// of running a live machine, so budget sharing is observable
        /// without privilege. A huge value spends all that remains.
        scripted_service_spend: Option<usize>,
        /// Tests-only scripted machine outcome: when set, the driver-hook
        /// machine service answers it instead of running a live machine.
        scripted_service_outcome: Option<Result<JointServiceProgress, SemanticRefusal>>,
        /// Tests-only scripted Joint-machine init outcome: when set,
        /// `initialize_joint` answers it without a live Session, so
        /// the driver's D5 wiring runs unprivileged. A scripted Ok
        /// marks the lane Joint, exactly as a live machine would.
        scripted_joint_init: Option<Result<(), SemanticRefusal>>,
        /// Tests-only count of `initialize_joint` calls.
        joint_init_calls: usize,
        /// Tests-only scripted Joint-commit begin outcome: when set,
        /// `begin_joint_commit` answers it without a live machine, so
        /// the driver's begin-once wiring runs unprivileged.
        scripted_joint_begin: Option<Result<(), JointCommitRefusal>>,
        /// Tests-only scripted running re-arm answer, taken once: the
        /// driver's re-arm wiring runs without a live machine.
        scripted_joint_rearm: Option<Option<bool>>,
        /// Tests-only posed latched phase: the stop gap's phase naming
        /// runs without a live machine.
        scripted_latched_phase: Option<Option<&'static str>>,
        /// Tests-only posed re-arm count: the stop gap's re-arm naming
        /// runs without a live machine.
        scripted_running_rearms: Option<u32>,
        /// Tests-only posed re-arm refusal: the stop gap's refusal
        /// naming runs without a live machine.
        scripted_rearm_refusal: Option<Option<RunningRearmRefusal>>,
        /// Tests-only: a commit poll before any begin answers Pending,
        /// as a live machine does, whatever outcome is scripted.
        commit_poll_needs_begin: bool,
        /// Tests-only count of `begin_joint_commit` calls.
        joint_commit_begin_calls: usize,
        /// Tests-only count of `service_joint` calls.
        joint_service_calls: usize,
        /// Tests-only scripted Joint-commit poll outcome: when set, each
        /// poll answers it without a live machine. Sticky (an infinite
        /// Pending stands in for an unbounded wedge); tests clear it
        /// explicitly. A scripted error never latches: the driver's
        /// conversion owns the verdict.
        scripted_commit_poll: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
        /// Tests-only scripted Joint-commit poll sequence: when non-empty,
        /// each poll pops its head without a live machine, ahead of the
        /// sticky `scripted_commit_poll`. Multi-step commit tests script
        /// Pending-then-Published here.
        scripted_commit_poll_queue: std::collections::VecDeque<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
        /// Tests-only scripted Finish begin outcome: when set, the begin
        /// answers it without a live machine, so the driver's begin-Ok
        /// arm runs unprivileged. Sticky; tests clear it explicitly.
        scripted_finish_begin: Option<Result<(), SemanticRefusal>>,
        /// Tests-only scripted Finish poll outcome: when set, each poll
        /// answers it without a live machine. Pending stays sticky
        /// across ticks; a Published answer moves the driver on.
        scripted_finish_poll: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
        /// Tests-only scripted Finish poll sequence: when non-empty,
        /// each poll pops its head without a live machine, ahead of the
        /// sticky `scripted_finish_poll`. Multi-step finish tests script
        /// Pending-then-Published here.
        scripted_finish_poll_queue: std::collections::VecDeque<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
        /// Tests-only count of `poll_joint_finish` calls: contract 5a
        /// pins zero polls past Published.
        finish_poll_calls: usize,
    }
}
