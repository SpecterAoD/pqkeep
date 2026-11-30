//! DE: Isolierte Plattform-FFI; Secret-Speicherbesitz bleibt im Root-Projekt.
//! EN: Isolated platform FFI; root retains ownership of protected secret storage.
#![deny(unsafe_op_in_unsafe_fn)]

mod encoded_path;
pub use encoded_path::EncodedPath;

#[cfg(windows)]
mod pipe_windows;
#[cfg(windows)]
pub use pipe_windows::pipe_read_ready;

mod wer;
pub use wer::WerFlags;
#[cfg(windows)]
mod rename_windows;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_fs;
#[cfg(windows)]
pub use rename_windows::{RENAME_STORAGE_WORDS, RenameInfo};
#[cfg(windows)]
pub use windows::{current_wer_flags, is_console, suppress_wer_heap_reporting, write_console};
#[cfg(windows)]
pub use windows_fs::{
    create_dir_native, create_private_dir, delete_on_close, file_id, is_private_own,
    persistent_acls, rename_no_replace, rename_replace,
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

#[cfg(all(windows, feature = "native-memory-fixture"))]
pub mod memory_fixture;

#[cfg(windows)]
mod path_windows;
#[cfg(windows)]
pub use path_windows::open_source;
#[cfg(windows)]
pub use path_windows::{
    absolute_path_into, create_file_write, open_directory_guard, open_file_read,
};

#[cfg(any(target_os = "linux", windows))]
mod source_metadata;
#[cfg(any(target_os = "linux", windows))]
pub use source_metadata::SourceMetadata;

#[cfg(target_os = "linux")]
mod core_limits_linux;
#[cfg(target_os = "linux")]
pub use core_limits_linux::core_limits_disabled;

#[cfg(windows)]
mod directory_windows;
#[cfg(windows)]
pub use directory_windows::DirectoryRead;
