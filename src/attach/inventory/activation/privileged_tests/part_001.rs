use crate::attach::inventory::capture::{
    CapturePhase, CaptureScope, ExtendWindow, InventoryCapture, MULTI_LINK_MAX_SITES,
    MULTI_LINK_MIN_SITES, ReadWindow, RetiredCapture, ScopeCustody, WitnessBatch, WitnessRow,
};
use crate::capacity::CallerBudget;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::discovery::identity::{bind_scanned_modules, pin_scanned_view_objects};
use crate::discovery::inventory_attach_set::tests as inventory_fx;
use crate::discovery::inventory_attach_set::{AbsorbOutcome, AttachVerdict, InventoryAttachSet};
use crate::discovery::scan::{
    CaptureWorkBudget, ScanOutcome, ScanRequest, ScannedInterface, ScannedModule, scan_process_view,
};
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionScope;
use crate::plan::Slot;
use crate::process::{PidPin, ProcessView, ProcessViewId};
use aya::maps::{Array, HashMap, Map, MapData, PerCpuArray, PerCpuHashMap};
#[cfg(not(feature = "stub-object-attributes"))]
use aya::programs::RawTracePoint;
use aya_obj::generated::{bpf_cmd, bpf_link_info, bpf_link_type, bpf_perf_event_type};
use p11scope_ebpf_common::inventory_callers::{CallerObjectKey, CallerObjectUse, EndpointObject};
#[cfg(not(feature = "stub-object-attributes"))]
use p11scope_ebpf_common::object_flow::INFO_LIVE_DEPTH;
use p11scope_ebpf_common::object_flow::InfoLiveSet;
use p11scope_ebpf_common::{
    CallStart, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT, EVIDENCE_CELLS, Event,
    ImageIdentity, RvKey, SlotSemantics, SlotStats, StartKey, THREAD_OWNER_LIMIT,
    ThreadOwnerControl, event_type,
};
use p11scope_manifest::elf::ElfSnapshot;
use p11scope_manifest::identity::{inspect_file, mapping_file_key};
use scopekit_heldfile::open_object;
use p11scope_manifest::maps::{Device, ObjectKey};
use sha2::{Digest as _, Sha256};
use std::io::{Read as _, Write as _};
use std::ops::ControlFlow;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
