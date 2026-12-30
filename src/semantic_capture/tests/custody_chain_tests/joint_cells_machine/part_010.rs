/// One call is in flight when the key history starts, so the program's image
/// is refused for it. With a cgroup only a recorded call says the program is a
/// member, so its later calls must still bind it: the refusal costs the key
/// history and nothing else.
#[test]
fn a_call_in_flight_at_the_start_costs_only_the_key_history_of_its_program() {
    let mut scene = pregrant_scene();
    scene.scene.real.scene.coordinator.set_cgroup_scope_for_test();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    // A record's time is its number times 1,000 ns. The setup call is older
    // than this test process, so it binds nobody; the wait needs it. The
    // calls in question are made now, by this process.
    let now = crate::attach::monotonic_ns().expect("a test clock reads") / 1_000;
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let in_flight = push_begin(&mut scene, pid, "C_Initialize", now + 1);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "it waits for the call's end"
    );
    // The bound of that wait has passed: the call is still running.
    scene.machine.set_pregrant_first_poll_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(2),
    ));
    assert!(drive_until_closed(&mut scene, 64), "the quantum closes");
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(coordinator.semantic_bindings().len(), 0);
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);

    scene.scene.drain.source_mut().push_record(in_flight.to_vec());
    scene.scene.push(pid, 0, "C_Initialize", now + 2);
    scene.scene.push(pid, 0, "C_Initialize", now + 3);
    reach_any(&mut scene, &["BindingKeys"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.semantic_bindings().len(),
        1,
        "the program is bound by its own call: {:?}",
        coordinator.registry().gaps()
    );
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    let api_total: u64 =
        crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
            &scene.scene.real.scene,
        )
        .iter()
        .filter_map(|row| row.0)
        .sum();
    assert!(
        api_total >= 2,
        "the later calls are recorded: {api_total}; {:?}",
        coordinator.registry().gaps()
    );
}

/// When the record of the open call's end is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndRead {
    /// Before the first call that starts after the closed batch.
    First,
    /// Like `First`, and published before the next call starts.
    Alone,
    /// In the batch of the next calls, behind them.
    Behind,
    /// After the next calls were published.
    Later,
    /// Not at all: the call runs until the end of the capture.
    Never,
}

/// A program that may be in a call when key tracking starts.
struct EarlyCallScene {
    machine: MachineScene,
    now: u64,
}

impl EarlyCallScene {
    fn new(scope: crate::attach::Scope) -> Self {
        let mut machine = MachineScene::with_initial_files_and_functions(
            1,
            &[0],
            &[
                "C_GetFunctionList",
                "C_Initialize",
                "C_OpenSession",
                "C_CloseSession",
                "C_CloseAllSessions",
                "C_Finalize",
                "C_Logout",
                "C_Login",
                "C_CreateObject",
                "C_DestroyObject",
                "C_FindObjectsInit",
                "C_FindObjects",
                "C_SignInit",
                "C_GenerateKeyPair",
                "C_SetAttributeValue",
                "C_SessionCancel",
            ],
            true,
        );
        let coordinator = &mut machine.scene.real.scene.coordinator;
        coordinator.set_scope_for_test(scope);
        publish_empty_first_quantum(&mut machine);
        let now = crate::attach::monotonic_ns().expect("a test clock reads") / 1_000;
        push_ordinary_payload(&mut machine, std::process::id(), "C_GetFunctionList", now);
        Self { machine, now }
    }

    fn call(&mut self, name: &str) {
        self.now += 1;
        let pid = std::process::id();
        self.machine.scene.push(pid, 0, name, self.now);
    }

    /// Starts calls, and the wait for their ends passes its bound.
    fn start_during(&mut self, names: &[&str]) -> Vec<[u8; 632]> {
        let mut ends = Vec::new();
        for name in names {
            self.now += 1;
            let pid = std::process::id();
            ends.push(push_begin(&mut self.machine, pid, name, self.now));
        }
        if names.is_empty() {
            return ends;
        }
        assert_eq!(drive_collecting_quiescent(&mut self.machine), "Collecting");
        let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(2);
        let machine = &mut self.machine.machine;
        machine.set_pregrant_first_poll_for_test(Some(long_ago));
        assert!(drive_until_closed(&mut self.machine, 64), "the batch closes");
        self.machine.published();
        ends
    }

    fn read(&mut self, ends: &[[u8; 632]]) {
        for end in ends {
            let source = self.machine.scene.drain.source_mut();
            source.push_record(end.to_vec());
        }
    }

    /// A session, a key made in it and a use of a key.
    fn work(&mut self) {
        for name in ["C_OpenSession", "C_CreateObject", "C_SignInit"] {
            self.call(name);
        }
    }

    /// The lane of this fixture has no capture of its own, so what it asks for
    /// to begin a new history is carried to the capture here, as a running
    /// lane does: first the new history, then its first call once more.
    fn publish(&mut self) {
        let asked = |scene: &Self| {
            let real = &scene.machine.scene.real;
            let registry = real.scene.coordinator.registry();
            let repeats = registry.gaps().iter().zip(registry.gap_repeats());
            let deferred = repeats
                .filter(|(gap, _)| {
                    gap.reason == "joint_birth_predecessor_first"
                        || gap.reason.starts_with("joint_window_loss_predecessor")
                })
                .map(|(_, repeats)| *repeats)
                .sum::<u64>();
            (real.lane.reseed_rearm_calls_for_test().len(), deferred)
        };
        let before = asked(self);
        self.machine.published();
        let after = asked(self);
        let real = &mut self.machine.scene.real;
        let images = real.lane.reseed_rearm_calls_for_test();
        let Some(image) = images.last().copied() else {
            return;
        };
        let capture = &mut real.h0.0.borrow_mut().capture;
        if after.0 > before.0 {
            capture.rearm_image_for_reseed(image);
        }
        if after.1 > before.1 {
            capture.reoffer_birth_for(image, 0);
        }
    }

    /// Sessions, keys and rows of key uses.
    fn rows(&self) -> (usize, usize, usize) {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let seen = registry.joint_observations(registry.published_revision());
        (seen.sessions.len(), seen.objects.len(), seen.key_operations.len())
    }

    fn gaps(&self) -> Vec<String> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let gaps = registry.gaps().iter();
        gaps.map(|gap| format!("{}: {}", gap.subject, gap.reason)).collect()
    }

    /// Four batches of work around the end of the calls in flight.
    fn course(scope: crate::attach::Scope, in_flight: &[&str], read: EndRead) -> Self {
        let mut scene = Self::new(scope);
        let ends = scene.start_during(in_flight);
        if matches!(read, EndRead::First | EndRead::Alone) {
            scene.read(&ends);
        }
        if read == EndRead::Alone {
            scene.publish();
        }
        scene.work();
        if read == EndRead::Behind {
            scene.read(&ends);
        }
        scene.publish();
        if read == EndRead::Later {
            scene.read(&ends);
        }
        for _ in 0..3 {
            scene.work();
            scene.publish();
        }
        scene
    }
}

fn every_scope() -> [crate::attach::Scope; 3] {
    use crate::attach::Scope;
    [
        Scope::Pid(std::process::id()),
        Scope::Cgroup {
            id: 1,
            path: "/early-call-test".into(),
            dir: std::sync::Arc::new(std::fs::File::open("/dev/null").expect("/dev/null opens")),
        },
        Scope::System,
    ]
}

/// A call in flight at the start may hide the session or key it makes, and
/// nothing else: what is opened and made after the start has its row.
#[test]
fn a_call_in_flight_at_the_start_hides_only_what_it_makes() {
    let mut wrong = Vec::new();
    for scope in every_scope() {
        // The same work, and no call was in flight.
        let all = EarlyCallScene::course(scope.clone(), &[], EndRead::Never).rows();
        assert!(all.0 >= 3 && all.2 >= 3, "{}: {all:?}", scope.kind());
        for in_flight in [
            &["C_OpenSession"][..],
            &["C_Login"],
            &["C_CreateObject"],
            &["C_GenerateKeyPair"],
            &["C_FindObjects"],
            &["C_SignInit"],
            &["C_OpenSession", "C_CreateObject", "C_SignInit"],
            &["C_Initialize"],
        ] {
            for read in [
                EndRead::First,
                EndRead::Alone,
                EndRead::Behind,
                EndRead::Later,
                EndRead::Never,
            ] {
                // Nothing else succeeds before the library has started.
                let before_work = matches!(read, EndRead::First | EndRead::Alone);
                if in_flight == ["C_Initialize"] && !before_work {
                    continue;
                }
                let course = || EarlyCallScene::course(scope.clone(), in_flight, read);
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(course));
                let Ok(scene) = ran else {
                    wrong.push(format!("{} {in_flight:?} {read:?}: given up", scope.kind()));
                    continue;
                };
                let rows = scene.rows();
                if rows != all {
                    let gaps = scene.gaps();
                    let course = format!("{} {in_flight:?} {read:?}", scope.kind());
                    wrong.push(format!("{course}: {rows:?}, not {all:?} {gaps:#?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One that may free handles could free one that was given out after the start.
/// The history ends at its return, and the next one has all that comes then.
/// Not with a cgroup: there the next history also waits for a scan that finds
/// the program in the group, and this world makes none.
#[test]
fn a_call_in_flight_at_the_start_that_frees_handles_ends_the_history_once() {
    use crate::attach::Scope;
    let mut wrong = Vec::new();
    for scope in [Scope::Pid(std::process::id()), Scope::System] {
        for name in [
            "C_Initialize",
            "C_Finalize",
            "C_CloseSession",
            "C_CloseAllSessions",
            "C_Logout",
            "C_DestroyObject",
        ] {
            for read in [
                EndRead::First,
                EndRead::Alone,
                EndRead::Behind,
                EndRead::Later,
            ] {
                let course = || EarlyCallScene::course(scope.clone(), &[name], read);
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(course));
                let Ok(mut scene) = ran else {
                    wrong.push(format!("{} {name} {read:?}: given up", scope.kind()));
                    continue;
                };
                for _ in 0..2 {
                    scene.work();
                    scene.publish();
                }
                let before = scene.rows();
                for _ in 0..2 {
                    scene.work();
                    scene.publish();
                }
                let after = scene.rows();
                if after.0 != before.0 + 2 || after.2 != before.2 + 2 {
                    let gaps = scene.gaps();
                    let course = format!("{} {name} {read:?}", scope.kind());
                    wrong.push(format!("{course}: {before:?} {after:?} {gaps:#?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
