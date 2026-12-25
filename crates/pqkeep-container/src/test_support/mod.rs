//! Only for tests: faults at fixed points of real file operations, emulated file system limits and small key files.
//! Everything applies to the current thread only and only while a returned guard lives.
#![allow(missing_docs, clippy::missing_panics_doc, clippy::must_use_candidate)]

pub mod faults;
pub mod fixture;
pub mod switches;
pub(crate) mod writer;

pub use crate::fs_identity::link_handle;
pub use crate::fsutil::{named_temps_only, open_unnamed};
