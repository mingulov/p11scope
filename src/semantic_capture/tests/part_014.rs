#[test]
fn unchanged_epoch_range_appearance_emits_exact_owned_file_loss() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.extra_range = true;
    let pin = io.pin.clone();
    let report = capture.refresh_with(&mut io, pin, 0).unwrap();
    assert_eq!(report.observations, vec![ObserveOutcome::CoverageFault]);
    let loss = report
        .outcomes()
        .iter()
        .find_map(|o| match o {
            TickOutcome::Invalidation(loss) => Some(loss),
            _ => None,
        })
        .unwrap();
    assert_eq!(loss.domain(), io.domain);
    assert!(
        matches!(loss.scope(), InvalidationScope::File { image, file_slot }
            if *image == (ImageIdentity { task_cookie: 1, exec_id: 1 }) && *file_slot == 0)
    );
    io.call(1, 0);
    assert_eq!(
        capture
            .tick_with(&mut io)
            .unwrap()
            .calls()
            .next()
            .unwrap()
            .route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(capture.router.instances_minted(), 1);
}
mod authority_controls {
    use super::*;
    struct ChildGuard(std::process::Child);
    impl ChildGuard {
        fn spawn() -> (Self, Arc<PidPin>) {
            let child = Self(
                std::process::Command::new("sleep")
                    .arg("30")
                    .die_with_parent()
                    .spawn()
                    .unwrap(),
            );
            let pin = Arc::new(PidPin::open(child.0.id()).unwrap());
            (child, pin)
        }
        fn end(&mut self) {
            self.0.kill().unwrap();
            self.0.wait().unwrap();
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[test]
    fn binding_capacity_is_once_only_and_keeps_existing_live_join() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        capture.limits.bindings = 1;
        let joined = prime(&mut capture, &mut io);
        io.call(2, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert_eq!(report.calls().count(), 1);
        assert_eq!(
            report.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::BindingCapacity)
        );
        assert_eq!(capture.tasks.bindings.len(), 1);
        assert_eq!(capture.router.pending_len(), 0);
        assert!(capture.work.jobs.is_empty());
        assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            joined
        );
    }
    #[test]
    fn proven_original_death_releases_capacity_after_permanent_retirement() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let (mut child, pin) = ChildGuard::spawn();
        io.pin = pin.clone();
        let mut capture = capture(&io);
        capture.limits.bindings = 1;
        prime(&mut capture, &mut io);
        child.end();
        assert!(pin.wait_ready(Some(Duration::ZERO)).unwrap());
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))))
        );
        assert!(capture.tasks.bindings.is_empty());
        io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
        io.call(2, 0);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(capture.tasks.bindings.len(), 1);
    }
    #[test]
    fn nonready_binding_preserves_the_original_pin_and_cached_positive() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let joined = prime(&mut capture, &mut io);
        for _ in 0..3 {
            assert!(capture.tick_with(&mut io).unwrap().outcomes().iter().all(|o|
                    !matches!(o, TickOutcome::Invalidation(i) if matches!(i.scope(), InvalidationScope::TaskRetired(_)))));
        }
        assert!(Arc::ptr_eq(&capture.tasks.bindings[&1].pin, &io.pin));
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            joined
        );
    }
    #[test]
    fn terminal_quota_rotates_past_a_live_prefix_on_empty_batches() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        capture.limits.terminal_reads = 1;
        prime(&mut capture, &mut io);
        let (mut child, pin) = ChildGuard::spawn();
        io.pin = pin;
        io.call(2, 0);
        assert!(matches!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(_)
        ));
        child.end();
        let a = capture.tick_with(&mut io).unwrap();
        let b = capture.tick_with(&mut io).unwrap();
        assert!(
            a.outcomes()
                .iter()
                .chain(b.outcomes())
                .any(|o| matches!(o, TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(2))))
        );
        assert!(capture.tasks.bindings.contains_key(&1));
        assert!(!capture.tasks.bindings.contains_key(&2));
    }
    #[test]
    fn live_binding_is_never_replaced_by_a_new_pin() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        prime(&mut capture, &mut io);
        let original = io.pin.clone();
        io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
        io.local = 1;
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            !report
                .calls()
                .any(|r| matches!(r.route(), Route::Joined(_)))
        );
        assert!(Arc::ptr_eq(&capture.tasks.bindings[&1].pin, &original));
        assert_eq!(capture.router.instances_minted(), 1);
    }
    #[test]
    fn scan_identity_and_file_mismatch_cannot_mint_or_bind() {
        for file in [false, true] {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            if file {
                io.output_file = Some(1);
            } else {
                io.output_image = Some(ImageIdentity {
                    task_cookie: 2,
                    exec_id: 1,
                });
            }
            io.call(1, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(
                !report
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.router.instances_minted(), 0);
            assert!(capture.tasks.bindings.is_empty());
        }
    }
    #[test]
    fn scan_slice_is_bounded_and_coalescing_keeps_original_deadline() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.fail_cookie = Some(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        let original = capture.work.jobs[0].deadline;
        assert!(io.attempts[0].1 <= io.now.checked_add(capture.limits.scan_slice).unwrap());
        io.now += Duration::from_millis(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        assert_eq!(capture.work.jobs.len(), 1);
        assert_eq!(capture.work.jobs[0].deadline, original);
        assert_eq!(capture.work.awaiting.len(), 2);
    }
    #[test]
    fn noncall_record_is_preserved_in_the_single_private_stream() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.records.push_back(DecodedEventRecord {
            joint_resource: None,
            base: EventRecord {
                event: p11scope_ebpf_common::Event {
                    event_type: u32::MAX,
                    image: ImageIdentity {
                        task_cookie: 9,
                        exec_id: 99,
                    },
                    session: 0xfeed_1234_5678_9abc,
                    ..Default::default()
                },
                ..Default::default()
            },
            object: None,
        });
        let report = capture.tick_with(&mut io).unwrap();
        let other = report
            .outcomes()
            .iter()
            .find_map(|o| match o {
                TickOutcome::Other(r) => Some(r),
                _ => None,
            })
            .expect("one retained noncall");
        assert_eq!(other.domain(), io.domain);
        assert_eq!(other.position(), Some(1));
        assert_eq!(other.record().event.session, 0xfeed_1234_5678_9abc);
        let debug = format!("{report:?}");
        assert!(!debug.contains("feed") && !debug.contains("183693"));
    }
    #[test]
    fn audit_invalidation_precedes_calls_and_keeps_pending_token_original() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.fail_cookie = Some(1);
        io.call(1, 0);
        capture.tick_with(&mut io).unwrap();
        let pending_token = *capture.work.awaiting.keys().next().unwrap();
        io.health.push_back(Err(scripted_health_error()));
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
        let tokens: Vec<_> = report.calls().map(|r| r.token()).collect();
        assert_eq!(tokens, vec![Some(pending_token), Some(pending_token + 1)]);
        assert!(report.calls().all(|r| r.domain() == io.domain
            && r.route() == Route::Unknown(UnknownReason::CoverageFault)));
    }
    #[test]
    fn shared_positions_do_not_alias_invalidations_and_collected_calls() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        prime(&mut capture, &mut io);
        io.health.push_back(Err(scripted_health_error()));
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        let invalidation = report
            .outcomes()
            .iter()
            .find_map(|o| match o {
                TickOutcome::Invalidation(i) => Some(i),
                _ => None,
            })
            .unwrap();
        assert_eq!(report.calls().next().unwrap().token(), Some(2));
        assert_eq!(invalidation.position(), Some(3));
        assert_ne!(
            invalidation.position(),
            report.calls().next().unwrap().token()
        );
    }
    #[test]
    fn a_scan_that_finished_after_its_slice_still_proves_its_calls() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.scan_advance = capture.limits.scan_slice + Duration::from_millis(1);
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .calls()
                .all(|r| matches!(r.route(), Route::Joined(_)))
        );
        assert_eq!(capture.router.instances_minted(), 1);
        assert_eq!(capture.late_reads(), 1);
        assert!(capture.work.jobs.is_empty());

        // Also when it finished after the calls' own time limit.
        io.scan_advance = capture.limits.pending_for + Duration::from_millis(1);
        io.call(2, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .calls()
                .all(|r| matches!(r.route(), Route::Joined(_)))
        );
        assert_eq!(capture.late_reads(), 2);
    }

    #[test]
    fn initial_pending_positive_does_not_invent_a_loss_barrier() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.call(1, 0);
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert_eq!(report.calls().count(), 2);
        assert!(
            report
                .calls()
                .all(|call| matches!(call.route(), Route::Joined(_)))
        );
        assert!(
            !report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(_)))
        );
        assert_eq!(capture.router.instances_minted(), 1);
    }
    #[test]
    fn accepted_epoch_change_retires_only_prior_ids_and_keeps_late_history() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        let Route::Joined(old) = prime(&mut capture, &mut io) else {
            unreachable!()
        };
        io.local = 1;
        io.call(1, 0);
        let report = capture.tick_with(&mut io).unwrap();
        let Route::Joined(new) = report.calls().next().unwrap().route() else {
            panic!("new epoch joins")
        };
        assert_ne!(new, old);
        let retired = report
            .outcomes()
            .iter()
            .find_map(|outcome| match outcome {
                TickOutcome::Invalidation(change) => match change.scope() {
                    InvalidationScope::InstancesRetired {
                        image,
                        file_slot,
                        ids,
                    } => Some((*image, *file_slot, ids)),
                    _ => None,
                },
                _ => None,
            })
            .expect("exact previous partitions retired");
        assert_eq!(
            retired.0,
            ImageIdentity {
                task_cookie: 1,
                exec_id: 1
            }
        );
        assert_eq!(retired.1, 0);
        assert_eq!(retired.2, &vec![old]);
        assert!(!retired.2.contains(&new));
        assert!(matches!(report.outcomes()[0], TickOutcome::Invalidation(_)));
        // Delivery after the boundary can still be a historical native call;
        // the explicit ended ID prevents consumers treating it as current.
        io.local = 0;
        io.call(1, 0);
        assert_eq!(
            capture
                .tick_with(&mut io)
                .unwrap()
                .calls()
                .next()
                .unwrap()
                .route(),
            Route::Joined(old)
        );
    }
    #[test]
    fn observation_eviction_emits_exact_old_ids_as_typed_loss() {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        *capture.router = InstanceRouter::new(
            io.domain,
            RouterLimits {
                observed_keys: 1,
                ..Default::default()
            },
        );
        let Route::Joined(old) = prime(&mut capture, &mut io) else {
            unreachable!()
        };
        io.call(2, 0);
        let report = capture.tick_with(&mut io).unwrap();
        assert!(
            report
                .calls()
                .any(|r| matches!(r.route(), Route::Joined(id) if id != old))
        );
        assert!(
            report
                .outcomes()
                .iter()
                .any(|o| matches!(o, TickOutcome::Invalidation(change)
                if matches!(change.scope(), InvalidationScope::InstancesRetired { image, ids, .. }
                    if image.task_cookie == 1 && ids == &vec![old])))
        );
    }

    mod successor_controls {
        use super::*;
        #[test]
        fn same_original_pin_cross_cookie_successor_retires_images_once() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 1_000_000, 0);
            let first = capture.tick_with(&mut io).unwrap();
            let Route::Joined(old) = first.calls().next().unwrap().route() else {
                panic!("old nonempty positive")
            };
            io.local = 1;
            io.fail_cookie = Some(1);
            io.call_image(1, 1_000_000, 0);
            assert!(capture.tick_with(&mut io).unwrap().calls().next().is_none());
            io.local = 0;
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            let images: Vec<_> = report
                .outcomes()
                .iter()
                .filter_map(|outcome| match outcome {
                    TickOutcome::Invalidation(i) => match i.scope() {
                        InvalidationScope::ImageRetired(image) => Some(*image),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
            assert_eq!(
                images,
                vec![ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1_000_000
                }]
            );
            assert!(report.calls().any(|call| call.image().task_cookie == 1
                && call.route() == Route::Unknown(UnknownReason::Retired)));
            assert!(report.calls().any(|call| call.image().task_cookie == 2
                && matches!(call.route(), Route::Joined(id) if id != old)));
            assert!(
                report
                    .outcomes()
                    .iter()
                    .all(|outcome| !matches!(outcome, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
            );
            assert_eq!(capture.tasks.bindings.len(), 2);
            assert!(Arc::ptr_eq(
                &capture.tasks.bindings[&1].pin,
                &capture.tasks.bindings[&2].pin
            ));
            io.call_image(2, 0, 0);
            let again = capture.tick_with(&mut io).unwrap();
            assert!(
                again
                    .calls()
                    .any(|call| matches!(call.route(), Route::Joined(_)))
            );
            assert!(
                again
                    .outcomes()
                    .iter()
                    .all(|outcome| !matches!(outcome, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_))))
            );
        }
        #[test]
        fn same_cookie_forward_exec_never_rolls_back_to_an_old_proof() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 2, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            io.call_image(1, 3, 0);
            let forward = capture.tick_with(&mut io).unwrap();
            assert!(forward.outcomes().iter().any(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(image) if image.exec_id == 2))));
            assert_eq!(capture.tasks.bindings.len(), 1);
            assert_eq!(capture.tasks.bindings[&1].image.exec_id, 3);
            io.local = 1;
            io.call_image(1, 2, 0);
            let old = capture.tick_with(&mut io).unwrap();
            assert!(!old.calls().any(|r| matches!(r.route(), Route::Joined(_))));
            assert_eq!(capture.tasks.bindings[&1].image.exec_id, 3);
            assert!(old.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(image) if image.exec_id == 3))));
        }
        #[test]
        fn equal_pid_different_arc_cannot_retire_another_cookie_binding() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            prime(&mut capture, &mut io);
            let original = io.pin.clone();
            io.pin = Arc::new(PidPin::open(original.pid()).unwrap());
            assert!(!Arc::ptr_eq(&original, &io.pin));
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(report.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_) | InvalidationScope::TaskRetired(_)))));
            assert!(Arc::ptr_eq(&capture.tasks.bindings[&1].pin, &original));
            assert_eq!(
                capture.tasks.bindings[&1].image,
                ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1
                }
            );
        }
        #[test]
        fn ready_aliases_consume_only_the_terminal_association_quota() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let (mut child, pin) = ChildGuard::spawn();
            io.pin = pin;
            let mut capture = capture(&io);
            capture.limits.terminal_reads = 1;
            io.call_image(1, 8, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            io.call_image(2, 0, 0);
            assert!(
                capture
                    .tick_with(&mut io)
                    .unwrap()
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.tasks.bindings.len(), 2);
            child.end();
            let first = capture.tick_with(&mut io).unwrap();
            assert_eq!(
                first
                    .outcomes()
                    .iter()
                    .filter(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
                    .count(),
                1
            );
            assert_eq!(capture.tasks.bindings.len(), 1);
            let second = capture.tick_with(&mut io).unwrap();
            assert_eq!(
                second
                    .outcomes()
                    .iter()
                    .filter(|o| matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::TaskRetired(_))))
                    .count(),
                1
            );
            assert!(capture.tasks.bindings.is_empty());
            io.pin = Arc::new(PidPin::open(std::process::id()).unwrap());
            io.last_health.fault = 1;
            io.call_image(1, 99, 1);
            io.call_image(2, 99, 1);
            let old = capture.tick_with(&mut io).unwrap();
            assert_eq!(old.calls().count(), 2);
            assert!(
                old.calls()
                    .all(|r| r.route() == Route::Unknown(UnknownReason::Retired))
            );
        }
        #[test]
        fn failed_postscan_health_cannot_promote_or_retire_a_binding() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            prime(&mut capture, &mut io);
            io.health.extend([
                Ok(Health {
                    fault: 0,
                    sticky: 0,
                }),
                Err(scripted_health_error()),
            ]);
            io.call_image(2, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert_eq!(capture.tasks.bindings.len(), 1);
            assert_eq!(
                capture.tasks.bindings[&1].image,
                ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1
                }
            );
            assert!(
                report
                    .calls()
                    .all(|r| r.route() == Route::Unknown(UnknownReason::CoverageFault))
            );
            assert!(report.outcomes().iter().all(|o| !matches!(o, TickOutcome::Invalidation(i)
                    if matches!(i.scope(), InvalidationScope::ImageRetired(_) | InvalidationScope::TaskRetired(_)))));
        }
        #[test]
        fn exec_zero_is_a_nonempty_positive_identity() {
            let mut io = ScriptIo::new(NativeDomainId::mint());
            let mut capture = capture(&io);
            io.call_image(1, 0, 0);
            let report = capture.tick_with(&mut io).unwrap();
            assert!(
                report
                    .calls()
                    .any(|r| matches!(r.route(), Route::Joined(_)))
            );
            assert_eq!(capture.router.ranges_retained(), 2);
            assert_eq!(capture.tasks.bindings[&1].image.exec_id, 0);
        }
    }
}
