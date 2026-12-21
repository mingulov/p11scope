
/// Early spawner death for the mapper mode: same custody rule as the
/// leader twin, with the held-file mapping report held open by a peer.
#[test]
fn zombie_mapper_early_spawner_death_leaves_no_survivor() {
    let dir = tempfile::tempdir().expect("mapper fixture tempdir creates");
    let held = dir.path().join("held-early");
    std::fs::write(&held, b"mapper early-death fixture\n").expect("held fixture writes");
    let (mut channel, mut report) = ([0; 2], [0; 2]);
    // SAFETY: two valid two-element arrays for pipe2.
    assert_eq!(
        unsafe { libc::pipe2(channel.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    assert_eq!(
        unsafe { libc::pipe2(report.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: pipe2 just returned these owned fds.
    let channel_read = unsafe { OwnedFd::from_raw_fd(channel[0]) };
    let channel_write = unsafe { OwnedFd::from_raw_fd(channel[1]) };
    // SAFETY: pipe2 just returned these owned fds.
    let report_read = unsafe { OwnedFd::from_raw_fd(report[0]) };
    let report_write = unsafe { OwnedFd::from_raw_fd(report[1]) };
    let mut path_var = b"P11SCOPE_D4Z_PATH=".to_vec();
    path_var.extend_from_slice(held.as_os_str().as_encoded_bytes());
    let bundle = HelperExec::with_vars(&[
        b"P11SCOPE_D4Z_MODE=mapper".to_vec(),
        format!("P11SCOPE_D4Z_WFD={}", report_write.as_raw_fd()).into_bytes(),
        path_var,
        b"P11SCOPE_D4Z_EXEC=1".to_vec(),
        format!("P11SCOPE_D4Z_OWNER={:010}", 0).into_bytes(),
    ]);
    let cr = channel_read.as_raw_fd();
    let cw = channel_write.as_raw_fd();
    let rr = report_read.as_raw_fd();
    let rw = report_write.as_raw_fd();
    let owner_value_ptr = {
        let prefix = b"P11SCOPE_D4Z_OWNER=".len();
        // SAFETY: the bundle just built the placeholder owner var at index 4.
        unsafe { bundle.env[4].as_ptr().add(prefix) as *mut u8 }
    };
    // SAFETY: the spawner child below only uses async-signal-safe calls.
    let spawner = unsafe { libc::fork() };
    assert!(spawner >= 0, "spawner fork failed");
    if spawner == 0 {
        unsafe {
            let me = libc::getpid() as u32;
            let mut digits = [b'0'; 10];
            let mut value = me;
            for slot in digits.iter_mut().rev() {
                *slot = b'0' + (value % 10) as u8;
                value /= 10;
            }
            core::ptr::copy_nonoverlapping(digits.as_ptr(), owner_value_ptr, 10);
            let spawner_pid = me;
            let fixture = libc::fork();
            if fixture < 0 {
                libc::_exit(90);
            }
            if fixture == 0 {
                libc::kill(libc::getpid(), libc::SIGSTOP);
                let keep = [rw];
                let drop_ends = [rr];
                bundle.exec_child(spawner_pid, &keep, &drop_ends);
            }
            let peer = libc::fork();
            if peer < 0 {
                libc::kill(fixture, libc::SIGKILL);
                libc::_exit(91);
            }
            if peer == 0 {
                libc::close(cw);
                libc::close(cr);
                libc::close(rw);
                libc::kill(libc::getpid(), libc::SIGSTOP);
                loop {
                    libc::pause();
                }
            }
            libc::close(cr);
            libc::close(rw);
            let mut pids = [0u8; 8];
            pids[0..4].copy_from_slice(&(fixture as u32).to_ne_bytes());
            pids[4..8].copy_from_slice(&(peer as u32).to_ne_bytes());
            let mut written = 0;
            while written < pids.len() {
                let done = libc::write(cw, pids.as_ptr().add(written).cast(), pids.len() - written);
                if done <= 0 {
                    libc::kill(fixture, libc::SIGKILL);
                    libc::kill(peer, libc::SIGKILL);
                    libc::_exit(92);
                }
                written += done as usize;
            }
            libc::close(cw);
            loop {
                libc::pause();
            }
        }
    }
    let spawner = spawner as u32;
    drop(report_read);
    drop(report_write);
    drop(channel_write);
    let Some((fixture, peer)) = d4_early_read_pids(cr) else {
        let mut status = 0;
        unsafe {
            libc::waitpid(spawner as libc::pid_t, &mut status, 0);
        }
        panic!("the spawner never reported its fixture and peer");
    };
    // SAFETY: the read end served its single report.
    unsafe {
        libc::close(cr);
    }
    std::mem::forget(channel_read);
    let fixture_start =
        crate::process::process_start_time(fixture).expect("the stopped fixture has a start time");
    let peer_start =
        crate::process::process_start_time(peer).expect("the stopped peer has a start time");
    d4_early_wait_state(fixture, "T", Duration::from_secs(10));
    d4_early_wait_state(peer, "T", Duration::from_secs(10));
    assert_eq!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture parents to the live spawner before the kill"
    );
    // SAFETY: signals only the owned spawner pid.
    unsafe {
        libc::kill(spawner as libc::pid_t, libc::SIGKILL);
    }
    let mut status = 0;
    // SAFETY: blocking reap of the SIGKILLed spawner; EINTR retries.
    loop {
        let waited = unsafe { libc::waitpid(spawner as libc::pid_t, &mut status, 0) };
        if waited == spawner as libc::pid_t {
            break;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR)
        );
    }
    assert_ne!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture reparented away from the dead spawner"
    );
    // SAFETY: resumes only the recorded fixture pid.
    unsafe {
        libc::kill(fixture as libc::pid_t, libc::SIGCONT);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut parked = false;
    let mut gone = false;
    while Instant::now() < deadline {
        if crate::process::process_start_time(fixture).is_ok_and(|birth| birth != fixture_start)
            || crate::process::process_start_time(fixture).is_err()
        {
            gone = true;
            break;
        }
        if d4_early_proc_state(fixture)
            .as_deref()
            .is_some_and(|state| state.starts_with('Z'))
            && d4_early_has_parked_survivor(fixture)
        {
            parked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    d4_early_kill_if_match(peer, peer_start);
    d4_early_kill_if_match(fixture, fixture_start);
    assert!(
        d4_early_gone(peer, peer_start, Duration::from_secs(5)),
        "the peer {peer} never died in cleanup"
    );
    assert!(
        d4_early_gone(fixture, fixture_start, Duration::from_secs(5)),
        "the fixture {fixture} never died in cleanup"
    );
    assert!(!parked, "the fixture parked a survivor against its adopter");
    assert!(gone, "the fixture neither exited nor parked a survivor");
}

/// Early spawner death for the go-gated mode: the spawner dies before
/// the helper exec, the go byte still arrives from the test (the report
/// reader stays held by the peer), and no survivor may park.
#[test]
fn blocked_early_spawner_death_leaves_no_survivor() {
    let (mut channel, mut go, mut tid) = ([0; 2], [0; 2], [0; 2]);
    // SAFETY: valid two-element arrays for pipe2.
    assert_eq!(
        unsafe { libc::pipe2(channel.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    assert_eq!(unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    assert_eq!(unsafe { libc::pipe2(tid.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: pipe2 just returned these owned fds.
    let channel_read = unsafe { OwnedFd::from_raw_fd(channel[0]) };
    let channel_write = unsafe { OwnedFd::from_raw_fd(channel[1]) };
    // SAFETY: pipe2 just returned these owned fds.
    let go_read = unsafe { OwnedFd::from_raw_fd(go[0]) };
    let go_write = unsafe { OwnedFd::from_raw_fd(go[1]) };
    // SAFETY: pipe2 just returned these owned fds.
    let tid_read = unsafe { OwnedFd::from_raw_fd(tid[0]) };
    let tid_write = unsafe { OwnedFd::from_raw_fd(tid[1]) };
    let bundle = HelperExec::with_vars(&[
        b"P11SCOPE_D4Z_MODE=blocked".to_vec(),
        format!("P11SCOPE_D4Z_GOFD={}", go_read.as_raw_fd()).into_bytes(),
        format!("P11SCOPE_D4Z_TIDFD={}", tid_write.as_raw_fd()).into_bytes(),
        format!("P11SCOPE_D4Z_OWNER={:010}", 0).into_bytes(),
    ]);
    let cr = channel_read.as_raw_fd();
    let cw = channel_write.as_raw_fd();
    let gr = go_read.as_raw_fd();
    let gw = go_write.as_raw_fd();
    let tr = tid_read.as_raw_fd();
    let tw = tid_write.as_raw_fd();
    let owner_value_ptr = {
        let prefix = b"P11SCOPE_D4Z_OWNER=".len();
        // SAFETY: the bundle just built the placeholder owner var at index 3.
        unsafe { bundle.env[3].as_ptr().add(prefix) as *mut u8 }
    };
    // SAFETY: the spawner child below only uses async-signal-safe calls.
    let spawner = unsafe { libc::fork() };
    assert!(spawner >= 0, "spawner fork failed");
    if spawner == 0 {
        unsafe {
            let me = libc::getpid() as u32;
            let mut digits = [b'0'; 10];
            let mut value = me;
            for slot in digits.iter_mut().rev() {
                *slot = b'0' + (value % 10) as u8;
                value /= 10;
            }
            core::ptr::copy_nonoverlapping(digits.as_ptr(), owner_value_ptr, 10);
            let spawner_pid = me;
            let fixture = libc::fork();
            if fixture < 0 {
                libc::_exit(90);
            }
            if fixture == 0 {
                libc::kill(libc::getpid(), libc::SIGSTOP);
                let keep = [gr, tw];
                let drop_ends = [gw, tr];
                bundle.exec_child(spawner_pid, &keep, &drop_ends);
            }
            let peer = libc::fork();
            if peer < 0 {
                libc::kill(fixture, libc::SIGKILL);
                libc::_exit(91);
            }
            if peer == 0 {
                libc::close(cw);
                libc::close(cr);
                libc::close(gr);
                libc::close(gw);
                libc::close(tw);
                libc::kill(libc::getpid(), libc::SIGSTOP);
                loop {
                    libc::pause();
                }
            }
            libc::close(cr);
            libc::close(gr);
            libc::close(tw);
            let mut pids = [0u8; 8];
            pids[0..4].copy_from_slice(&(fixture as u32).to_ne_bytes());
            pids[4..8].copy_from_slice(&(peer as u32).to_ne_bytes());
            let mut written = 0;
            while written < pids.len() {
                let done = libc::write(cw, pids.as_ptr().add(written).cast(), pids.len() - written);
                if done <= 0 {
                    libc::kill(fixture, libc::SIGKILL);
                    libc::kill(peer, libc::SIGKILL);
                    libc::_exit(92);
                }
                written += done as usize;
            }
            libc::close(cw);
            loop {
                libc::pause();
            }
        }
    }
    let spawner = spawner as u32;
    drop(go_read);
    drop(tid_read);
    drop(tid_write);
    drop(channel_write);
    let Some((fixture, peer)) = d4_early_read_pids(cr) else {
        let mut status = 0;
        unsafe {
            libc::waitpid(spawner as libc::pid_t, &mut status, 0);
        }
        panic!("the spawner never reported its fixture and peer");
    };
    // SAFETY: the read end served its single report.
    unsafe {
        libc::close(cr);
    }
    std::mem::forget(channel_read);
    let fixture_start =
        crate::process::process_start_time(fixture).expect("the stopped fixture has a start time");
    let peer_start =
        crate::process::process_start_time(peer).expect("the stopped peer has a start time");
    d4_early_wait_state(fixture, "T", Duration::from_secs(10));
    d4_early_wait_state(peer, "T", Duration::from_secs(10));
    assert_eq!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture parents to the live spawner before the kill"
    );
    // SAFETY: signals only the owned spawner pid.
    unsafe {
        libc::kill(spawner as libc::pid_t, libc::SIGKILL);
    }
    let mut status = 0;
    // SAFETY: blocking reap of the SIGKILLed spawner; EINTR retries.
    loop {
        let waited = unsafe { libc::waitpid(spawner as libc::pid_t, &mut status, 0) };
        if waited == spawner as libc::pid_t {
            break;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR)
        );
    }
    assert_ne!(
        d4_early_proc_ppid(fixture),
        Some(spawner),
        "the fixture reparented away from the dead spawner"
    );
    // SAFETY: resumes only the recorded fixture pid.
    unsafe {
        libc::kill(fixture as libc::pid_t, libc::SIGCONT);
    }
    // The go byte still arrives (from the held write end) while the TID
    // reader stays held by the peer; EPIPE only means the fixture already
    // exited without cloning.
    // SAFETY: writing one go byte down the held go pipe.
    let _ = unsafe { libc::write(gw, [1u8].as_ptr().cast(), 1) };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut parked = false;
    let mut gone = false;
    while Instant::now() < deadline {
        if crate::process::process_start_time(fixture).is_ok_and(|birth| birth != fixture_start)
            || crate::process::process_start_time(fixture).is_err()
        {
            gone = true;
            break;
        }
        if d4_early_proc_state(fixture)
            .as_deref()
            .is_some_and(|state| state.starts_with('Z'))
            && d4_early_has_parked_survivor(fixture)
        {
            parked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    d4_early_kill_if_match(peer, peer_start);
    d4_early_kill_if_match(fixture, fixture_start);
    drop(go_write);
    assert!(
        d4_early_gone(peer, peer_start, Duration::from_secs(5)),
        "the peer {peer} never died in cleanup"
    );
    assert!(
        d4_early_gone(fixture, fixture_start, Duration::from_secs(5)),
        "the fixture {fixture} never died in cleanup"
    );
    assert!(!parked, "the fixture parked a survivor against its adopter");
    assert!(gone, "the fixture neither exited nor parked a survivor");
}
