//! DE: Isolierte Plattform-FFI; Secret-Speicherbesitz bleibt im Root-Projekt.
//! EN: Isolated platform FFI; root retains ownership of protected secret storage.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(target_os = "linux", feature = "residue-scan"))]
pub mod stack_fixture;

mod wer;
pub use wer::WerFlags;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_fs;
#[cfg(windows)]
pub use windows::{current_wer_flags, is_console, suppress_wer_heap_reporting, write_console};
#[cfg(windows)]
pub use windows_fs::{
    create_private_dir, delete_on_close, file_id, is_private_own, persistent_acls, publish_pending,
    rename_no_replace, rename_replace,
};
#[cfg(windows)]
mod console_input;
#[cfg(windows)]
mod console_input_mode;
#[cfg(windows)]
mod console_input_record;
#[cfg(windows)]
pub use console_input::{ConsoleInputEvent, read_console_input};
#[cfg(windows)]
pub use console_input_mode::ConsoleInputMode;
#[cfg(windows)]
pub use console_input_record::CONSOLE_INPUT_STORAGE;

#[cfg(all(windows, feature = "native-input-fixture"))]
pub mod input_fixture;

#[cfg(target_os = "linux")]
mod core_limits_linux;
#[cfg(target_os = "linux")]
pub use core_limits_linux::core_limits_disabled;

#[cfg(all(windows, feature = "residue-scan"))]
pub mod residue_scan;

#[cfg(all(any(target_os = "linux", windows), feature = "secret-stack"))]
pub mod clear_regs;
#[cfg(all(any(target_os = "linux", windows), feature = "hardened"))]
pub mod hardened;
#[cfg(all(any(target_os = "linux", windows), feature = "secret-heap"))]
pub mod secret_heap;
#[cfg(all(any(target_os = "linux", windows), feature = "secret-stack"))]
pub mod secret_stack;

mod encoded_path;
pub use encoded_path::EncodedPath;

mod source_file;
#[cfg(target_os = "linux")]
pub use source_file::open_regular_at;
pub use source_file::open_regular_nofollow;

#[cfg(windows)]
mod parent_chain;
#[cfg(windows)]
pub use parent_chain::hold_ancestors;

#[cfg(target_os = "linux")]
mod linux_parent;
#[cfg(target_os = "linux")]
pub use linux_parent::{open_directory, open_parent};

#[cfg(target_os = "linux")]
mod linux_publish;
#[cfg(target_os = "linux")]
pub use linux_publish::{link_output, unnamed_output};
