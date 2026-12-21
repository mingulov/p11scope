
/// J16×promote (B after retire): promote issues no native call; the
/// single minted completion stands unchanged for the retire-then-
/// promote order (retire is lane-owned, admission driver-owned).
fn joint_cell_j16_promote_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::Promote));
    let before = snapshot_completion(&scene);
    assert_completed_detach_preserved(&mut scene);
    assert_completion_unchanged(&scene, &before);
}

/// J16×replace_foreign (X O): the foreign replace is refused and
/// returns the completion unchanged; the completed owner is kept.
fn joint_cell_j16_replace_foreign_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::ReplaceForeign));
    let before = snapshot_completion(&scene);
    assert_completed_detach_preserved(&mut scene);
    assert_completion_unchanged(&scene, &before);
}

/// J16×capture_error (E): the capture error is the first error kept
/// against the completed detach; it refuses every later poll while
/// the completed state is preserved. The completion is unasserted:
/// this cell carries no O.
fn joint_cell_j16_capture_error_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::CaptureError));
    scene
        .owner
        .as_mut()
        .expect("detach owner")
        .failures
        .push(CAPTURE_ERROR.to_owned());
    assert_completed_error_kept(&mut scene, CAPTURE_ERROR);
}

/// J16×sink_failure (E): twins capture_error; the sink/capture
/// distinction lives in the lane I/O seams, not the detach seam.
fn joint_cell_j16_sink_failure_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::SinkFailure));
    scene
        .owner
        .as_mut()
        .expect("detach owner")
        .failures
        .push(SINK_FAILURE.to_owned());
    assert_completed_error_kept(&mut scene, SINK_FAILURE);
}

/// J16×held_install (H): H (the held install reclaimed once with
/// RunStopped) is driver-owned; the reclaim issues no detach call, so
/// the native cell proves the completed detach and minted completion
/// undisturbed.
fn joint_cell_j16_held_install_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::HeldInstall));
    let before = snapshot_completion(&scene);
    assert_completed_detach_preserved(&mut scene);
    assert_completion_unchanged(&scene, &before);
}

/// J16×sigint2 (O): the second signal after the joined detach keeps
/// the completed owner and the minted completion; nothing is
/// unsettled, so no typed exit is needed.
fn joint_cell_j16_sigint2_body(mut scene: NativeScene, event: JointEvent) {
    assert!(matches!(event, JointEvent::Sigint2));
    let before = snapshot_completion(&scene);
    assert_completed_detach_preserved(&mut scene);
    assert_completion_unchanged(&scene, &before);
}

// The 27 state×event cells plus the J14×promote alias.

joint_cell!(
    joint_cell_j14_stop,
    JointState::J14,
    JointEvent::Stop,
    joint_cell_j14_stop_body
);
joint_cell!(
    joint_cell_j14_deadline,
    JointState::J14,
    JointEvent::Deadline,
    joint_cell_j14_deadline_body
);
joint_cell!(
    joint_cell_j14_cancel,
    JointState::J14,
    JointEvent::Cancel,
    joint_cell_j14_cancel_body
);
joint_cell!(
    joint_cell_j14_promote,
    JointState::J14,
    JointEvent::Promote,
    joint_cell_j14_promote_body
);
joint_cell!(
    joint_cell_j14_replace_foreign,
    JointState::J14,
    JointEvent::ReplaceForeign,
    joint_cell_j14_replace_foreign_body
);
joint_cell!(
    joint_cell_j14_capture_error,
    JointState::J14,
    JointEvent::CaptureError,
    joint_cell_j14_capture_error_body
);
joint_cell!(
    joint_cell_j14_sink_failure,
    JointState::J14,
    JointEvent::SinkFailure,
    joint_cell_j14_sink_failure_body
);
joint_cell!(
    joint_cell_j14_held_install,
    JointState::J14,
    JointEvent::HeldInstall,
    joint_cell_j14_held_install_body
);
joint_cell!(
    joint_cell_j14_sigint2,
    JointState::J14,
    JointEvent::Sigint2,
    joint_cell_j14_sigint2_body
);
joint_cell!(
    joint_cell_j15_stop,
    JointState::J15,
    JointEvent::Stop,
    joint_cell_j15_stop_body
);
joint_cell!(
    joint_cell_j15_deadline,
    JointState::J15,
    JointEvent::Deadline,
    joint_cell_j15_deadline_body
);
joint_cell!(
    joint_cell_j15_cancel,
    JointState::J15,
    JointEvent::Cancel,
    joint_cell_j15_cancel_body
);
joint_cell!(
    joint_cell_j15_promote,
    JointState::J15,
    JointEvent::Promote,
    joint_cell_j15_promote_body
);
joint_cell!(
    joint_cell_j15_replace_foreign,
    JointState::J15,
    JointEvent::ReplaceForeign,
    joint_cell_j15_replace_foreign_body
);
joint_cell!(
    joint_cell_j15_capture_error,
    JointState::J15,
    JointEvent::CaptureError,
    joint_cell_j15_capture_error_body
);
joint_cell!(
    joint_cell_j15_sink_failure,
    JointState::J15,
    JointEvent::SinkFailure,
    joint_cell_j15_sink_failure_body
);
joint_cell!(
    joint_cell_j15_held_install,
    JointState::J15,
    JointEvent::HeldInstall,
    joint_cell_j15_held_install_body
);
joint_cell!(
    joint_cell_j15_sigint2,
    JointState::J15,
    JointEvent::Sigint2,
    joint_cell_j15_sigint2_body
);
joint_cell!(
    joint_cell_j16_stop,
    JointState::J16,
    JointEvent::Stop,
    joint_cell_j16_stop_body
);
joint_cell!(
    joint_cell_j16_deadline,
    JointState::J16,
    JointEvent::Deadline,
    joint_cell_j16_deadline_body
);
joint_cell!(
    joint_cell_j16_cancel,
    JointState::J16,
    JointEvent::Cancel,
    joint_cell_j16_cancel_body
);
joint_cell!(
    joint_cell_j16_promote,
    JointState::J16,
    JointEvent::Promote,
    joint_cell_j16_promote_body
);
joint_cell!(
    joint_cell_j16_replace_foreign,
    JointState::J16,
    JointEvent::ReplaceForeign,
    joint_cell_j16_replace_foreign_body
);
joint_cell!(
    joint_cell_j16_capture_error,
    JointState::J16,
    JointEvent::CaptureError,
    joint_cell_j16_capture_error_body
);
joint_cell!(
    joint_cell_j16_sink_failure,
    JointState::J16,
    JointEvent::SinkFailure,
    joint_cell_j16_sink_failure_body
);
joint_cell!(
    joint_cell_j16_held_install,
    JointState::J16,
    JointEvent::HeldInstall,
    joint_cell_j16_held_install_body
);
joint_cell!(
    joint_cell_j16_sigint2,
    JointState::J16,
    JointEvent::Sigint2,
    joint_cell_j16_sigint2_body
);
joint_cell!(
    joint_pending_detach_retains_owner_then_promotes_b,
    JointState::J14,
    JointEvent::Promote,
    joint_cell_j14_promote_body
);
