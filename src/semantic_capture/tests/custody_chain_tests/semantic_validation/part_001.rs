use crate::discovery::engine::inventory_coordinator::semantics::{
    AttestedSubset, SemanticInputs, engine_for_test,
};
use crate::discovery::identity::PinnedObjects;
use p11scope_ebpf_common::capture;
use p11scope_manifest::identity::{inspect_file, mapping_file_key};
use scopekit_heldfile::open_object;
use p11scope_manifest::manifest::*;
use std::cell::RefCell;
use std::rc::Rc;
