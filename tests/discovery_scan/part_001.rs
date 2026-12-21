use p11scope::discovery::scan::{
    CaptureWorkBudget, ScanLimits, ScanOutcome, ScanRequest, ScannedTable, scan_pid,
};
use p11scope_manifest::manifest::{
    FunctionRecord, Manifest, Resolution, SurfaceRecord, SurfaceSource, Version, WalkOutcome,
};
use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
