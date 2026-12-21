use p11scope_ebpf_common::instance::{
    STAMP_LOCAL_FAULT, STAMP_NO_FILE, STAMP_NO_TASK, STAMP_OVERFLOW, STAMP_SHARED_MM, STAMP_VALID,
};

fn domain() -> NativeDomainId {
    static DOMAIN: std::sync::OnceLock<NativeDomainId> = std::sync::OnceLock::new();
    *DOMAIN.get_or_init(NativeDomainId::mint)
}

fn image(task_cookie: u64, exec_id: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie,
        exec_id,
    }
}

const COOKIE: u64 = 0x51;
const FILE: u32 = 3;
const BASE_A: u64 = 0x7f00_0000_0000;
const BASE_B: u64 = 0x7f10_0000_0000;
const TEXT: u64 = 0x2000;

/// One shared-object load: r-- at offset 0, r-x text at 0x1000, rw data.
fn load(base: u64) -> Vec<MapRange> {
    vec![
        MapRange::new(base, base + 0x1000, 0, false),
        MapRange::new(base + 0x1000, base + 0x3000, 0x1000, true),
        MapRange::new(base + 0x3000, base + 0x4000, 0x3000, false),
    ]
}

fn reading(local: u64, global: u64, fault: u64) -> EpochReading {
    EpochReading {
        cookie: COOKIE,
        local,
        record_flags: 0,
        global,
        fault,
        sticky: 0,
    }
}

fn observation(local: u64, global: u64, fault: u64, ranges: Vec<MapRange>) -> StableObservation {
    StableObservation {
        file_slot: FILE,
        reading: reading(local, global, fault),
        ranges,
        // Acquired at fence 0 (no audit yet); post-audit acceptances use
        // `fresh` to stamp the router's current fence instead.
        fence: 0,
    }
}

/// A scan acquired now: stamps the router's current publication fence, as
/// the capture loop does before scanning. Pre-reset cached scans keep
/// their old stamp and observe as `StaleEra`.
fn fresh(router: &InstanceRouter, mut observation: StableObservation) -> StableObservation {
    observation.fence = router.fence();
    observation
}

fn stamp(local: u32, global: u32, fault: u32) -> InstanceStamp {
    InstanceStamp {
        epoch: local,
        global,
        fault,
        file_slot_plus1: (FILE + 1) as u16,
        flags: STAMP_VALID,
    }
}

fn call(token: u64, stamp: InstanceStamp, ip: u64) -> CallFacts {
    CallFacts {
        token,
        domain: domain(),
        image: image(COOKIE, 0),
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(ip),
        attached_offset: Some(ip & 0xfff | TEXT),
    }
}

/// The IP of the attached endpoint (file offset TEXT) in the load at `base`.
fn ip_in(base: u64) -> u64 {
    base + TEXT
}

fn router() -> InstanceRouter {
    InstanceRouter::new(domain(), RouterLimits::default())
}

fn observation_for(cookie: u64, local: u64, ranges: Vec<MapRange>) -> StableObservation {
    observation_for_epochs(cookie, local, 0, ranges)
}

fn observation_for_epochs(
    cookie: u64,
    local: u64,
    global: u64,
    ranges: Vec<MapRange>,
) -> StableObservation {
    observation_at(cookie, FILE, local, global, ranges)
}

fn observation_at(
    cookie: u64,
    file: u32,
    local: u64,
    global: u64,
    ranges: Vec<MapRange>,
) -> StableObservation {
    StableObservation {
        file_slot: file,
        reading: EpochReading {
            cookie,
            local,
            record_flags: 0,
            global,
            fault: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    }
}

fn call_for(token: u64, cookie: u64, stamp: InstanceStamp, ip: u64) -> CallFacts {
    CallFacts {
        token,
        domain: domain(),
        image: image(cookie, 0),
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(ip),
        attached_offset: Some(ip & 0xfff | TEXT),
    }
}

fn joined(route: Route) -> InstanceId {
    match route {
        Route::Joined(id) => id,
        other => panic!("expected a join, got {other:?}"),
    }
}
