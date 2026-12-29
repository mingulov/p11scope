//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/selected_detailed.rs

use super::*;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::FileExt as _;

#[test]
fn selected_backend_refuses_host_before_any_backend_or_links() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let original = std::sync::Arc::new(crate::process::PidPin::open(std::process::id()).unwrap());
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let files = || panic!("asked about files");
            let error =
                select_selected_way(&original, selection, &|| Err(refusal), files).unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
        }
    }
}

fn state_cell(initial: u64) -> (StateControl, std::fs::File) {
    // SAFETY: valid NUL-terminated name, no pointers escape the syscall.
    let fd = unsafe { libc::memfd_create(c"p11scope-selected-state".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: memfd_create returned a fresh owned descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page size");
    file.set_len(page as u64).expect("size state backing");
    file.write_at(&initial.to_le_bytes(), 0)
        .expect("seed state");
    let control = StateControl::new(file.as_fd()).expect("wrap state fd");
    (control, file)
}

fn load(file: &std::fs::File) -> u64 {
    let mut word = [0u8; 8];
    file.read_at(&mut word, 0).expect("read state");
    u64::from_le_bytes(word)
}

/// The pre-link preparation failure names its site and settles cleanup.
#[test]
fn selected_before_links_names_its_site() {
    let failure =
        SelectedPreparationFailure::before_links(anyhow::anyhow!("selected original exited"));
    assert_eq!(
        failure.semantic_refusal(),
        crate::inventory_semantics::SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SelectedBeforeLinks
        ),
        "the pre-link failure names its site"
    );
    assert_eq!(failure.cleanup_status(), SelectedCleanupStatus::Settled);
}

#[test]
fn active_value_matches_bpf_gate() {
    // The BPF gate (crates/ebpf/native/selected_detailed.h) admits
    // capture only at SELECTED_ACTIVE == 2; the C host test pins the
    // 1->2 CAS there. This pins the userspace mirror.
    assert_eq!(ACTIVE, 2);
    assert_eq!(CLOSED, 1);
    assert_eq!(TERMINAL, 3);
}

#[test]
fn activation_wins_only_from_closed() {
    let (control, file) = state_cell(CLOSED);
    control.activate().expect("closed activates");
    assert_eq!(load(&file), ACTIVE);
    control.active().expect("active readback");
    assert!(control.closed().is_err());
    assert!(control.activate().is_err(), "second activation loses");
    assert_eq!(load(&file), ACTIVE);
}

#[test]
fn activation_refuses_zero_and_terminal_without_mutation() {
    for initial in [0, TERMINAL, 99] {
        let (control, file) = state_cell(initial);
        assert!(control.activate().is_err());
        assert_eq!(load(&file), initial);
        assert!(control.active().is_err());
    }
}

#[test]
fn close_after_active_reaches_terminal() {
    let (control, file) = state_cell(CLOSED);
    control.activate().expect("closed activates");
    control.close().expect("close active");
    assert_eq!(load(&file), TERMINAL);
    control.terminal().expect("terminal readback");
    assert!(control.activate().is_err());
    control.close().expect("close is idempotent");
    assert_eq!(load(&file), TERMINAL);
}

#[test]
fn activation_race_never_manufactures_state() {
    for _ in 0..32 {
        let (control, file) = state_cell(CLOSED);
        let control = std::sync::Arc::new(control);
        // At most one winner per round; the loser refused honestly.
        std::thread::scope(|scope| {
            let worker = std::sync::Arc::clone(&control);
            let activated = scope.spawn(move || worker.activate().is_ok());
            control.close().expect("racy close");
            activated.join().expect("join racy activation")
        });
        let final_word = load(&file);
        assert!(
            final_word == ACTIVE || final_word == TERMINAL,
            "unexpected state {final_word}"
        );
        // Settlement is one-way from here.
        control.close().expect("settle");
        assert_eq!(load(&file), TERMINAL);
    }
}

#[test]
fn selection_activation_requires_bound_original() {
    let (state, file) = state_cell(CLOSED);
    let selection = NativeSelection {
        state,
        target: SelectedTarget::default(),
        original: None,
        parent: None,
    };
    let error = selection
        .activate()
        .expect_err("unbound activation refuses");
    assert!(
        format!("{error:#}").contains("without bound original custody"),
        "unexpected refusal: {error:#}"
    );
    assert_eq!(load(&file), CLOSED);
}

/// DR37 native-minter twins: the production [`NativeActivationSource`]
/// core mints only for a bound, live, still-closed selection whose
/// domain and image name the expected binding, with readback. The
/// state cell is a real mmapable fd (the `StateControl` mapping
/// path), the original is a real pinned process, the CAS is the
/// genuine `CLOSED -> ACTIVE` exchange: only BPF publication itself
/// is absent.
fn minter_target(cookie: u64, exec_id: u64) -> SelectedTarget {
    SelectedTarget {
        mode: 1,
        tgid: std::process::id(),
        cookie,
        exec_id,
        parent_kind: 1,
    }
}

fn minter_selection(
    initial: u64,
    target: SelectedTarget,
    original: Option<std::sync::Arc<crate::process::PidPin>>,
) -> (NativeSelection, std::fs::File) {
    let (state, file) = state_cell(initial);
    (
        NativeSelection {
            state,
            target,
            original,
            parent: None,
        },
        file,
    )
}

fn minter_binding(
    domain: crate::attach::capture::NativeDomainId,
    cookie: u64,
    exec_id: u64,
) -> crate::inventory_promotion::lifecycle::SelectedActivationBinding {
    crate::inventory_promotion::lifecycle::SelectedActivationBinding::new(
        domain,
        7,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id,
        },
    )
}

fn live_original() -> std::sync::Arc<crate::process::PidPin> {
    std::sync::Arc::new(
        crate::process::PidPin::open(std::process::id()).expect("the test process pins itself"),
    )
}

#[test]
fn minter_activates_bound_closed_selection_with_readback() {
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("mint domain");
    let (selection, file) = minter_selection(CLOSED, minter_target(9, 10), Some(live_original()));
    let expected = minter_binding(domain, 9, 10);
    let receipt = activate_native_selection(Some(&selection), Some(domain), &expected)
        .expect("bound closed selection activates");
    assert!(
        receipt.matches(expected),
        "the minted receipt names the activated binding"
    );
    assert_eq!(load(&file), ACTIVE);
    // Exactly once: the second CAS loses honestly instead of
    // manufacturing a second receipt.
    assert!(
        matches!(
            activate_native_selection(Some(&selection), Some(domain), &expected),
            Err(NativeActivationRefusal::NotClosed)
        ),
        "a second activation loses"
    );
    assert_eq!(load(&file), ACTIVE);
}

#[test]
fn minter_refuses_foreign_binding_without_mutation() {
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("mint domain");
    let foreign = crate::attach::capture::NativeDomainId::try_mint().expect("mint domain");
    assert_ne!(domain, foreign);
    for expected in [
        minter_binding(foreign, 9, 10),
        minter_binding(domain, 11, 10),
        minter_binding(domain, 9, 12),
    ] {
        let (selection, file) =
            minter_selection(CLOSED, minter_target(9, 10), Some(live_original()));
        assert!(
            matches!(
                activate_native_selection(Some(&selection), Some(domain), &expected),
                Err(NativeActivationRefusal::BindingMismatch)
            ),
            "foreign binding refuses"
        );
        assert_eq!(load(&file), CLOSED);
    }
    // No domain at all (no image owner published) disagrees too.
    let (selection, file) = minter_selection(CLOSED, minter_target(9, 10), Some(live_original()));
    assert!(
        matches!(
            activate_native_selection(Some(&selection), None, &minter_binding(domain, 9, 10)),
            Err(NativeActivationRefusal::BindingMismatch)
        ),
        "missing domain refuses"
    );
    assert_eq!(load(&file), CLOSED);
}

#[test]
fn minter_refuses_unpublished_and_settled_cells_without_mutation() {
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("mint domain");
    let expected = minter_binding(domain, 9, 10);
    // Never published: no selection exists.
    assert!(
        matches!(
            activate_native_selection(None, Some(domain), &expected),
            Err(NativeActivationRefusal::NotClosed)
        ),
        "unpublished selection refuses"
    );
    // Already active or terminal: the CAS precondition is gone.
    for initial in [ACTIVE, TERMINAL, 0, 99] {
        let (selection, file) =
            minter_selection(initial, minter_target(9, 10), Some(live_original()));
        assert!(
            matches!(
                activate_native_selection(Some(&selection), Some(domain), &expected),
                Err(NativeActivationRefusal::NotClosed)
            ),
            "non-closed cell refuses"
        );
        assert_eq!(load(&file), initial);
    }
}

#[test]
fn minter_refuses_dead_original_without_mutation() {
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("mint domain");
    let expected = minter_binding(domain, 9, 10);
    // A child pinned live, then reaped: the pid cannot be reused
    // before the wait, so the pin names exactly the exited child.
    let mut child = std::process::Command::new("true")
        .spawn()
        .expect("spawn a short-lived child");
    let pid = child.id();
    let pin = crate::process::PidPin::open(pid).expect("pin the live child");
    assert!(child.wait().expect("reap the child").success());
    assert!(
        pin.original_exited().expect("exit reads"),
        "the reaped child reads exited"
    );
    let target = SelectedTarget {
        mode: 1,
        tgid: pid,
        cookie: 9,
        exec_id: 10,
        parent_kind: 1,
    };
    let (selection, file) = minter_selection(CLOSED, target, Some(std::sync::Arc::new(pin)));
    // Unbound custody refuses the same closed way.
    let (unbound, unbound_file) = minter_selection(CLOSED, minter_target(9, 10), None);
    for (selection, file) in [(&selection, &file), (&unbound, &unbound_file)] {
        assert!(
            matches!(
                activate_native_selection(Some(selection), Some(domain), &expected),
                Err(NativeActivationRefusal::NotClosed)
            ),
            "dead or missing original refuses"
        );
        assert_eq!(load(file), CLOSED);
    }
}
