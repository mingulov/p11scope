use artifact_contract_exec_stub::write_executable_stub_via_waited_child;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::sync::Mutex;
use support::DieWithParent as _;
