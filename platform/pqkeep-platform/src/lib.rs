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
mod windows_path;
#[cfg(windows)]
mod windows_private_file;
#[cfg(windows)]
pub use windows::{current_wer_flags, is_console, suppress_wer_heap_reporting, write_console};
#[cfg(windows)]
pub use windows_fs::{
    create_private_dir, delete_on_close, file_id, is_private_own, persistent_acls,
    rename_no_replace, rename_replace,
};
#[cfg(windows)]
pub use windows_private_file::{UnprotectedTarget, create_private_file};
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
#[cfg(target_os = "linux")]
mod own_group_linux;
#[cfg(target_os = "linux")]
pub use own_group_linux::own_group_is_private;

#[cfg(all(windows, feature = "residue-scan"))]
pub mod residue_scan;

#[cfg(all(any(target_os = "linux", windows), feature = "secret-stack"))]
pub mod clear_regs;
#[cfg(all(any(target_os = "linux", windows), feature = "hardened"))]
pub mod hardened;
#[cfg(all(windows, feature = "secret-stack"))]
#[path = "working_set_windows.rs"]
pub mod lock_quota;
#[cfg(all(test, any(target_os = "linux", windows), feature = "secret-stack"))]
mod overlap_tests;
#[cfg(all(any(target_os = "linux", windows), feature = "secret-heap"))]
pub mod secret_heap;
#[cfg(all(any(target_os = "linux", windows), feature = "secret-stack"))]
pub mod secret_stack;

mod encoded_path;
pub use encoded_path::EncodedPath;
