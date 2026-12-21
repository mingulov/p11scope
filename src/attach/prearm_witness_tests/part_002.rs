
// userfaultfd ABI (linux/userfaultfd.h): ioctl numbers and structs for
// the held-teardown holder. Verified against the host headers.
// musl `ioctl` takes a c_int request, glibc a c_ulong one; the `as`
// casts keep the identical bit patterns (the numbers set the high bit).
#[cfg(target_env = "musl")]
const UFFDIO_API_NR: libc::c_int = 0xC018_AA3F_u32 as libc::c_int;
#[cfg(target_env = "musl")]
const UFFDIO_REGISTER_NR: libc::c_int = 0xC020_AA00_u32 as libc::c_int;
#[cfg(target_env = "musl")]
const UFFDIO_ZEROPAGE_NR: libc::c_int = 0xC020_AA04_u32 as libc::c_int;
#[cfg(not(target_env = "musl"))]
const UFFDIO_API_NR: libc::c_ulong = 0xC018_AA3F;
#[cfg(not(target_env = "musl"))]
const UFFDIO_REGISTER_NR: libc::c_ulong = 0xC020_AA00;
#[cfg(not(target_env = "musl"))]
const UFFDIO_ZEROPAGE_NR: libc::c_ulong = 0xC020_AA04;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

#[repr(C)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
struct UffdioZeropage {
    range: UffdioRange,
    mode: u64,
    zeropage: i64,
}

/// The held-teardown holder: pins the member's address space with an
/// open `/proc/<pid>/environ`, then blocks reading it into a
/// userfaultfd page until the parent creates the release file (after
/// finalize). The open fd (not the read) is the deterministic pin:
/// `mem_open` takes the mm reference, so the member's teardown cannot
/// complete while this fd is open.
fn fixture_holder() {
    let member: u32 = std::env::var(ENV_MEMBER_PID)
        .expect("member pid")
        .parse()
        .expect("numeric member pid");
    let release = std::env::var(ENV_RELEASE).expect("release path");
    // SAFETY: userfaultfd creation; checked return.
    let uffd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC) };
    assert!(uffd >= 0, "userfaultfd (need privileges)");
    let uffd = uffd as i32;
    let mut api = UffdioApi {
        api: 0xAA,
        features: 0,
        ioctls: 0,
    };
    // SAFETY: version handshake on our own uffd fd.
    assert_eq!(
        unsafe { libc::ioctl(uffd, UFFDIO_API_NR, &mut api) },
        0,
        "UFFDIO_API"
    );
    // SAFETY: one anonymous page for the stalled read destination.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED, "stall page");
    let mut register = UffdioRegister {
        range: UffdioRange {
            start: page as u64,
            len: 4096,
        },
        mode: 1, // UFFDIO_REGISTER_MODE_MISSING
        ioctls: 0,
    };
    // SAFETY: register our own page on our own uffd fd.
    assert_eq!(
        unsafe { libc::ioctl(uffd, UFFDIO_REGISTER_NR, &mut register) },
        0,
        "UFFDIO_REGISTER"
    );
    // The resolver thread: waits for the fault, then for the parent's
    // release file, then resolves with a zero page. The page crosses the
    // thread boundary as an integer (raw pointers are not `Send`).
    let page_addr = page as u64;
    let resolver = std::thread::spawn(move || {
        let mut msg = [0u8; 32];
        let mut got = 0;
        while got < msg.len() {
            // SAFETY: blocking read of one uffd message.
            let chunk =
                unsafe { libc::read(uffd, msg[got..].as_mut_ptr().cast(), msg.len() - got) };
            assert!(chunk > 0, "uffd message read");
            got += chunk as usize;
        }
        assert_eq!(msg[0], UFFD_EVENT_PAGEFAULT, "page-fault event");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !Path::new(&release).exists() {
            assert!(Instant::now() < deadline, "release file never appears");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut zero = UffdioZeropage {
            range: UffdioRange {
                start: page_addr,
                len: 4096,
            },
            mode: 0,
            zeropage: 0,
        };
        // SAFETY: resolve our own fault with a zero page.
        assert_eq!(
            unsafe { libc::ioctl(uffd, UFFDIO_ZEROPAGE_NR, &mut zero) },
            0,
            "UFFDIO_ZEROPAGE"
        );
    });
    use std::os::unix::io::AsRawFd as _;
    let environ = std::fs::File::open(format!("/proc/{member}/environ"))
        .expect("open member environ (pins the mm)");
    say("PINNED");
    // SAFETY: blocking read into our own registered page; the fault
    // stalls until the resolver runs (after the parent's finalize).
    let got = unsafe { libc::read(environ.as_raw_fd(), page, 4096) };
    assert!(got >= 0, "environ read drains after release");
    resolver.join().expect("resolver thread");
    say(&format!("DONE {got}"));
}

/// The nested-pidns probe: unshares a PID namespace, then spawns the
/// inner (no fork: `Command` children of an unshared parent enter the
/// new namespace, and forking this multithreaded test image is unsafe).
/// Forwards the inner report, then PROBE-OK.
fn fixture_nested_probe() {
    // SAFETY: unshare marks future children for a new PID namespace.
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWPID) },
        0,
        "unshare pidns (need privileges)"
    );
    let so = std::env::var(ENV_SO).expect("fixture so path");
    let mut inner_command = crate::test_support::isolation::command(ENTRYPOINT, "nested_inner");
    inner_command.arg("--ignored").env(ENV_SO, so);
    let inner = inner_command.output().expect("spawn nested inner");
    let report = String::from_utf8_lossy(&inner.stdout);
    for line in report.lines() {
        say(&format!("INNER {line}"));
    }
    say(&format!(
        "INNER-STATUS {}",
        inner.status.code().unwrap_or(-1)
    ));
    assert!(inner.status.success(), "inner probe exits clean");
    say("PROBE-OK");
}

/// Runs inside the nested namespace: the witness must refuse.
fn fixture_nested_inner() {
    assert!(
        !pidns_initial(),
        "inner really runs nested: {:?}",
        crate::pidns::observer()
    );
    let so = PathBuf::from(std::env::var(ENV_SO).expect("fixture so path"));
    match super::start(
        &[so],
        &crate::attach::Scope::System,
        pidns_initial(),
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    ) {
        Err(Unavailable::Pidns(_)) => {
            say("PIDNS-UNAVAILABLE");
        }
        Err(other) => panic!("nested start must refuse with Pidns: {other:?}"),
        Ok(_) => panic!("nested start must refuse, not attach"),
    }
}
