    // SPDX-License-Identifier: GPL-3.0-or-later
    // SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
    // Driver home of the Joint state×event cells (§8.7): J0–J11 ×
    // {cancel, promote, held_install, replace_foreign, sigint2}, J9/J11 ×
    // {stop, deadline, capture_error, sink_failure}, J16 × retire_own,
    // J12/J13 × {stop, deadline, cancel, promote, replace_foreign,
    // capture_error, sink_failure, held_install, sigint2} = 87 cells.
    //
    // Scenes are driver-level: a substituted lane with the retained-frame
    // seam set (production jointness is the live machine, which unit
    // tests cannot build; the seam drives the same driver branch),
    // finished through the real H0 stop where the cell needs a
    // completable finish, latched where the cell needs a disposition.
    // J0–J8 share the pre-finish scene (machine phases are
    // Machine-home detail); J9/J11 share the dispositioned scene with
    // per-state latch reasons; J10 presets the in-flight finish; J16
    // presets the post-publish retire. J12/J13 retain a publication
    // through the real loop — pending (flag) or failed (flag plus the
    // retention error) — and drive the event against the suspended
    // driver; cells whose codes exclude U retain through a polling
    // finish or clear the flag once the pending commit publishes, so
    // the substituted commit refusal (which unit lanes always raise)
    // never invents a finite stop the codes do not claim. Every cell
    // asserts its codes from the §8.7 table: R (begin once, publish
    // once, retire once), O (kept until joined, held after), N (the
    // wound-down chain), E (first error kept), B (B untouched), X
    // (proof retained unchanged), H (reclaim once with RunStopped,
    // never installs), T (typed exit: held, no join, no mint), U (the
    // finite stop), P (no commit replay, attempt 1), G (the suspension
    // gate does no terminal I/O).

    use super::*;

    /// The contract cell macro: the test name is passed as an argument
    /// (no `paste`). Each invocation builds its state with `scene_for`
    /// and runs its body against the built scene and event.
    macro_rules! joint_cell {
        ($name:ident, $state:expr, $event:expr, $body:expr) => {
            #[test]
            fn $name() {
                $body(scene_for($state), $event)
            }
        };
    }

    /// The Driver home's states: J0–J11 plus the retiring J16 and the
    /// retained publications J12/J13.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum JointState {
        J0,
        J1,
        J2,
        J3,
        J4,
        J5,
        J6,
        J7,
        J8,
        J9,
        J10,
        J11,
        J12,
        J13,
        J16,
    }

    /// The Driver home's events.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum JointEvent {
        Stop,
        Deadline,
        Cancel,
        Promote,
        RetireOwn,
        ReplaceForeign,
        CaptureError,
        SinkFailure,
        HeldInstall,
        Sigint2,
    }

    /// The cell scene: an owned coordinator and display plus the state.
    /// Bodies seat the lane the state prescribes and build the driver.
    struct Scene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        display: Display,
        state: JointState,
    }

    fn scene_for(state: JointState) -> Scene {
        Scene {
            coordinator: coordinator(),
            display: headless_display().display,
            state,
        }
    }

    /// What seating a lane observes: its domain plus the shared
    /// drop, poll and join counters.
    struct Seat {
        domain: NativeDomainId,
        drops: Rc<Cell<usize>>,
        polls: Rc<Cell<usize>>,
        completes: Rc<Cell<usize>>,
    }

    /// The J11 graph refusal planted in the engine: the hold prefers a
    /// recorded terminal graph refusal over the default abandon reason
    /// (§6.4), so J11's first error is this text, not the default.
    const GRAPH_REFUSAL_J11: &str = "terminal graph refused before native mutation";

    /// The exact first error a dispositioned (J9/J11) abandon keeps:
    /// J9 the default reason, J11 its recorded graph refusal.
    fn expected_disp_first_error(state: JointState) -> &'static str {
        match state {
            JointState::J11 => GRAPH_REFUSAL_J11,
            _ => "joint finish disposition required",
        }
    }

    /// Seat the state-prescribed lane on a fresh driver: pre-finish
    /// lanes finished with the frame held, dispositioned lanes
    /// unfinished with the per-state latch, J10 unfinished with a
    /// scripted in-flight finish (begin Ok, polls Pending), J16
    /// finished with the frame held. Every namespace is quiesced
    /// retire-ready through the real path. Cells needing another
    /// detach script build their lane by hand.
    fn seat_state_lane(driver: &mut ClassicDriver<'_>, state: JointState) -> Seat {
        use crate::inventory_semantics::SemanticRefusal;
        let io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        let polls = Rc::clone(&io.polls);
        let completes = Rc::clone(&io.completes);
        let finished = !matches!(state, JointState::J9 | JointState::J10 | JointState::J11);
        let mut lane = joint_lane(io, finished);
        // The kept-lane spy watches the shell, not the I/O: a take
        // legitimately releases the substituted I/O (production
        // drops the live capture the same way) while keeping the
        // shell, so an I/O spy cannot tell kept from dropped.
        lane.set_drop_spy_for_test(Rc::clone(&drops));
        match state {
            JointState::J9 => lane.note_joint_finish_failure(SemanticRefusal::Unavailable),
            JointState::J10 => {
                lane.set_scripted_finish_begin_for_test(Some(Ok(())));
                lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
            }
            JointState::J11 => {
                lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
                // J11 is a real engine graph refusal, not just a latch:
                // the machine latched from its failed progress, and the
                // hold prefers the recorded refusal text (§6.4).
                driver
                    .coordinator
                    .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
            }
            _ => {}
        }
        let domain = lane.domain();
        driver.semantic = Some(lane);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        Seat {
            domain,
            drops,
            polls,
            completes,
        }
    }

    /// Flip the winding lane's retained frame (the seal drain).
    fn set_winding_frame(driver: &mut ClassicDriver<'_>, on: bool) {
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .lane
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(on);
    }

    /// Record a promotion-installed lane without cancelling: the
    /// promotion stays active for stop-with-install cells.
    fn install_promotion_active(driver: &mut ClassicDriver<'_>) -> NativeDomainId {
        use crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test;
        let display = driver.display.as_mut().expect("display");
        assert!(display.promotion_enable(CaptureId::new(11)));
        display
            .queue_promotion_request_for_test(
                scripted_promotion_view_for_test(),
                CallerId(3),
                ModuleId(5),
            )
            .expect("exact pair queues");
        let taken = display.take_promotion_request().expect("mailbox holds it");
        let domain = driver.semantic.as_ref().expect("lane").domain();
        driver.installed_promotion = Some(InstalledPromotion {
            capture: CaptureId::new(11),
            request: taken.id(),
            pair: crate::inventory_promotion::PromotionPair::new(3, 5),
        });
        domain
    }

    /// Plant a real held install handoff (I4): B's request through a live
    /// promoter, a baseline genuinely derived for the live self-pin, a proof
    /// minted over the lane's binding through the real validator, a really
    /// reserved capacity, and a sealed lane over a unit shell — posed as the
    /// Installing handoff the stop reclaims. The only scripted atoms are the
    /// native image observations (cookie/exec) and fresh counters,
    /// unobservable unprivileged; every checkable relation holds through the
    /// production constructors and validators. The sealed lane's shell domain
    /// is its own (nothing on the reclaim path joins it to the binding).
    fn plant_held_install(driver: &mut ClassicDriver<'_>) {
        use crate::attach::selected_detailed::SelectedConstructionPermit;
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use crate::inventory_promotion::lifecycle::{
            NativeCasReceipt, PendingInstall, SelectedActivationBinding, SelectedActivationProof,
            scripted_promotion_view_with_baseline_for_test,
        };
        use crate::inventory_promotion::{CaptureId, Promoter};
        use crate::inventory_semantics::selected::ProvisionalSelectedLane;
        use p11scope_ebpf_common::ImageIdentity;
        use std::sync::Arc;

        let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
        let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
        let incarnation = 1u32;
        let (cookie, exec_id) = (0xC00u64, 0xE9Eu64);
        let view = scripted_promotion_view_with_baseline_for_test(
            pin.pid(),
            pin.start_time(),
            incarnation,
            custody,
            cookie,
            exec_id,
        );
        let mut promoter = Promoter::new();
        assert!(promoter.enable(CaptureId::new(11)));
        promoter
            .request(Arc::clone(&view), CallerId(3), ModuleId(5))
            .expect("exact pair queues");
        let request = promoter.take_request().expect("mailbox holds it");
        let baseline = view
            .baseline()
            .expect("paired")
            .for_request(&request, &pin, incarnation)
            .expect("genuine derivation");
        let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
        let generation = 7u64;
        let image = ImageIdentity {
            task_cookie: cookie,
            exec_id,
        };
        let binding = SelectedActivationBinding::new(domain, generation, image);
        let receipt = NativeCasReceipt::scripted(binding);
        let proof =
            SelectedActivationProof::mint(&request, binding, receipt).expect("receipt matches");
        let capacity = driver
            .coordinator
            .reserve_promotion_install()
            .expect("capacity reserves");
        let permit = SelectedConstructionPermit::scripted_for_test(
            crate::events::EventsDomain::test_standin(pin.pid() as u64),
            Arc::clone(&pin),
            crate::attach::Scope::Pid(pin.pid()),
            domain,
            image,
            generation,
            baseline,
        );
        let lane = wind_down_lane(WindDownIo::completing());
        let sealed = ProvisionalSelectedLane::scripted_for_test(lane, permit);
        assert!(
            proof.matches_lane(sealed.activation_binding()),
            "the proof authorizes exactly this lane"
        );
        driver.lifecycle.seed_installing_for_test(request);
        driver.pending_install = Some(PendingInstall::from_parts(proof, sealed, capacity));
    }

    /// The H aftermath (I4): the stop took the planted handoff, the service
    /// genuinely disposed it through the real poll path and now idles, and
    /// the terminal end is honestly reported.
    fn assert_reclaim_settled(driver: &mut ClassicDriver<'_>) {
        assert!(
            driver.lifecycle.is_idle(),
            "H: the disposal settles the service"
        );
        assert!(
            gaps(driver)
                .iter()
                .any(|(subject, _)| subject == "selected promotion ended"),
            "H: the terminal end reports honestly: {:?}",
            gaps(driver)
        );
    }

    /// B waits: queued, idle, nothing parked (B).
    fn assert_b_untouched(driver: &mut ClassicDriver<'_>) {
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "B waits (B)"
        );
        assert!(driver.lifecycle.is_idle(), "B prepares nothing (B)");
        assert!(driver.pending_install.is_none(), "B parks nothing (B)");
    }

    /// J0–J8 × cancel (R O): the cancel winds A down through the real
    /// stopping leg; the finish begins once, completes once, retires
    /// once, and the lane is kept until joined.
    fn cancel_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        // Gated detach: the cancel winds A down through the real
        // stopping leg while the seal drains; the drained retry retires
        // on one joined receipt.
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let completes = Rc::clone(&io.completes);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Published,
            "R: the finish publishes"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the pending detach holds the retire"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        set_winding_frame(&mut driver, false);
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "R: the finish completes once"
        );
        assert_eq!(completes.get(), 1, "N: one joined receipt across the hold");
        assert_eq!(submits.get(), 1, "N: one submit across the hold");
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert_eq!(
            driver.joint_begin_calls, 1,
            "R: a further cancel never re-begins"
        );
        driver.coordinator.stage_semantic_batch(
            crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 9),
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
            "R: the retired domain stays refused: {:?}",
            gaps(&mut driver)
        );
    }

    /// J0–J8 × promote (R O B): A completes while the queued B waits
    /// untouched; B is processed only after A retires.
    fn promote_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        // Gated detach: the cancel winds A down through the real
        // stopping leg while the seal drains; the drained retry retires
        // on one joined receipt.
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let completes = Rc::clone(&io.completes);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        queue_request(driver.display.as_mut().expect("display"));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "A holds while its detach stays pending"
        );
        assert_b_untouched(&mut driver);
        assert!(
            driver.semantic.is_none(),
            "B installs nothing while A winds down (B)"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        set_winding_frame(&mut driver, false);
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "R: the finish completes once"
        );
        assert_eq!(completes.get(), 1, "N: one joined receipt across the hold");
        assert_eq!(submits.get(), 1, "N: one submit across the hold");
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
            "B is taken once A retired (B)"
        );
    }

    /// J0–J8 × held_install (R O N H): the stop begins the active
    /// finish once, reclaims once with RunStopped without installing,
    /// and the wound-down chain completes the lane.
    fn heldinstall_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "R: the finish publishes"
        );
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.domain() == seat.domain),
            "H: the live lane stays A"
        );
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept until joined");
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_lane_stopped();
        assert_eq!(seat.completes.get(), 1, "N: one joined receipt");
        assert!(
            driver.semantic.is_none(),
            "N: the wound-down lane completes"
        );
        assert_eq!(seat.drops.get(), 1, "O: released after the join");
        assert_eq!(driver.joint_begin_calls, 1, "R: never re-begun");
        assert_reclaim_settled(&mut driver);
    }

    /// J0–J8 × sigint2 (O T): the second stop holds the lane through
    /// the typed exit: no join, no mint.
    fn sigint2_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let (io, gate) = WindDownIo::gated();
        let polls = Rc::clone(&io.polls);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "the first stop publishes"
        );
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the second stop takes the typed exit"
        );
        assert!(driver.semantic.is_none(), "O: the lane is held");
        assert_eq!(drops.get(), 0, "O: held means never dropped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        let polls_at_hold = polls.get();
        release_gate(&gate);
        driver.on_tick();
        driver.on_tick();
        assert_eq!(
            polls.get(),
            polls_at_hold,
            "T: nothing joins after the hold"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish held for exit"),
            "T: the typed exit records honestly: {:?}",
            gaps(&mut driver)
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }

    /// J9/J11 × cancel (O E): the cancel abandons the dispositioned
    /// finish and holds its owner with the first error kept.
    fn cancel_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert_eq!(
            winding.finish,
            JointFinishDriver::Abandoned,
            "a dispositioned begin abandons"
        );
        assert!(winding.lane.is_none(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            abandons[0].1,
            expected_disp_first_error(state),
            "E: the gap carries the first error"
        );
    }

    /// J9/J11 × promote (O E B): the dispositioned finish abandons
    /// while the queued B waits untouched.
    fn promote_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert_eq!(winding.finish, JointFinishDriver::Abandoned);
        assert!(winding.lane.is_none(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_b_untouched(&mut driver);
        assert!(
            driver.semantic.is_none(),
            "B installs nothing behind the abandoned finish (B)"
        );
    }

    /// J9/J11 × held_install (U H): the stop abandons through the
    /// finite stop and reclaims once with RunStopped.
    fn heldinstall_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned stop abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "U: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "U: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "U: the abandon records honestly: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert_reclaim_settled(&mut driver);
    }

    /// J9/J11 × sigint2 (O T E): the first stop already abandons; the
    /// second changes nothing: held, unjoined, unminted, first error.
    fn sigint2_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
        assert!(driver.semantic.is_none(), "O: the lane is held");
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the second stop changes nothing"
        );
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(seat.polls.get(), 0, "T: the detach is never even reaped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
    }

    /// J9/J11 × stop (U E): the bare stop abandons the dispositioned
    /// finish with the first error kept.
    fn stop_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Stop));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned stop abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "U: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "U: the abandon records honestly: {:?}",
            gaps(&mut driver)
        );
    }

    /// J9/J11 × deadline (U E): the expired deadline is really
    /// applied — the Driver records it as the retention cause through
    /// the real loop helper (F1: cause ownership is driver-side,
    /// never machine-owned) — then the suspended tick abandons the
    /// dispositioned finish with the first error kept.
    fn deadline_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Deadline));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (run, _) = retain_publication(&mut driver, state, event, false);
        assert_eq!(
            run.stop_cause,
            Some(ZeroPassCause::Deadline),
            "the Driver records the deadline cause (F1)"
        );
        driver.on_tick();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned finish abandons under the deadline"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
    }

    /// J9/J11 × capture_error (U E): the capture failure is really
    /// applied — the begin refuses with the attachment error and
    /// latches it — then the stop abandons with the first error kept.
    fn capture_disp_body(scene: Scene, event: JointEvent) {
        use crate::inventory_semantics::SemanticRefusal;
        assert!(matches!(event, JointEvent::CaptureError));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        if state == JointState::J11 {
            driver
                .coordinator
                .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
        }
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_begin_for_test(Some(Err(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::JointDomain,
        ))));
        driver.semantic = Some(lane);
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the capture failure abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
    }
