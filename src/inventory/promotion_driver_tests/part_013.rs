/// The operator switches one key-operations lane off while its commit
/// pends, then selects the next one. The passes go on publishing, and
/// nothing the driver kept about the first lane reaches the second.
#[test]
fn cancel_during_a_pending_commit_leaves_nothing_for_the_next_lane() {
    use crate::inventory_capture::PassCommitProgress;
    use crate::inventory_semantics::{JointCommitRefusal, SemanticRefusal};
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);

    let mut first = joint_lane(WindDownIo::completing(), true);
    first.set_scripted_joint_begin_for_test(Some(Ok(())));
    first.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat.install(first);
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Pending)
    ));
    // No live machine here, so its service refuses: the first lane's own
    // refusal, which the driver keeps for that lane's stop.
    driver.on_tick();
    assert!(driver.seat.tick_refusal().is_some());
    for _ in 0..7 {
        assert!(driver.seat.retry_commit(SemanticRefusal::ProviderStorage));
    }

    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert!(driver.seat.is_empty(), "the cancel took the lane out");
    driver
        .retiring
        .as_mut()
        .and_then(|retiring| retiring.winding.as_mut())
        .and_then(|winding| winding.seat.lane_mut())
        .expect("the first lane winds down")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the first lane retired");
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Published)
    ));

    let mut second = joint_lane(WindDownIo::completing(), false);
    second.commit_poll_needs_begin_for_test();
    second.set_scripted_joint_begin_for_test(Some(Ok(())));
    second.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Published(
        crate::discovery::engine::inventory_coordinator::BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.seat.install(second);
    let published = (0..5)
        .filter(|_| {
            matches!(
                driver.poll_commit(true),
                Ok(PassCommitProgress::Published)
            )
        })
        .count();
    assert_eq!(published, 5, "every pass beside the second lane publishes");
    assert_eq!(driver.seat.commit_retries(), 0);

    // The second lane stops without a reason of its own: its gap does not
    // borrow the first lane's.
    driver
        .seat
        .lane_mut()
        .expect("the second lane is seated")
        .set_scripted_joint_begin_for_test(Some(Err(JointCommitRefusal::DispositionRequired)));
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Published)
    ));
    let stops: Vec<_> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert!(stops[0].1.starts_with("DispositionRequired;"), "{stops:?}");
}
