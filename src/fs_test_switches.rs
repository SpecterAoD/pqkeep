//! DE: Nur Tests (Linux): Schalter, die Dateisystemgrenzen nachbilden (#338) – kein `/proc/self/fd`,
//! kein `renameat2(RENAME_NOREPLACE)`, Hardlinks wie auf vfat, FAT-Mount-Masken. Gelten für den Thread, solange der
//! Rückgabewert lebt. EN: Tests only (Linux): switches emulating file-system limits (#338) – no
//! `/proc/self/fd`, no `renameat2(RENAME_NOREPLACE)`, hard links like vfat, FAT mount masks. Per
//! thread while the returned value lives.
use std::cell::Cell;
use std::thread::LocalKey;

thread_local! {
    static NO_PROC: Cell<bool> = const { Cell::new(false) };
    static NO_RENAME_NOREPLACE: Cell<bool> = const { Cell::new(false) };
    static NO_HARD_LINKS: Cell<bool> = const { Cell::new(false) };
    static CASE_INSENSITIVE: Cell<bool> = const { Cell::new(false) };
    static MOUNT_MASKS: Cell<Option<(u32, u32)>> = const { Cell::new(None) };
}

struct Reset(&'static LocalKey<Cell<bool>>);

impl Drop for Reset {
    fn drop(&mut self) {
        self.0.with(|f| f.set(false));
    }
}

fn set(key: &'static LocalKey<Cell<bool>>) -> impl Drop {
    key.with(|f| f.set(true));
    Reset(key)
}

pub(crate) fn no_proc() -> bool {
    NO_PROC.with(Cell::get)
}

pub(crate) fn no_rename_noreplace() -> bool {
    NO_RENAME_NOREPLACE.with(Cell::get)
}

pub(crate) fn no_hard_links() -> bool {
    NO_HARD_LINKS.with(Cell::get)
}

pub(crate) fn case_insensitive() -> bool {
    CASE_INSENSITIVE.with(Cell::get)
}

/// DE: Dateisystem ohne Unterscheidung der Schreibweise. EN: File system that ignores case.
pub(crate) fn ignoring_case() -> impl Drop {
    set(&CASE_INSENSITIVE)
}

/// DE: `/proc/self/fd` als nicht verfügbar behandeln. EN: Treat `/proc/self/fd` as unavailable.
pub(crate) fn without_proc() -> impl Drop {
    set(&NO_PROC)
}

/// DE: `renameat2(RENAME_NOREPLACE)` wie auf FAT. EN: `renameat2(RENAME_NOREPLACE)` as on FAT.
pub(crate) fn without_rename_noreplace() -> impl Drop {
    set(&NO_RENAME_NOREPLACE)
}

/// DE: Hardlinks scheitern mit `EPERM` wie auf vfat. EN: Hard links fail with `EPERM` like vfat.
pub(crate) fn hard_links_like_vfat() -> impl Drop {
    set(&NO_HARD_LINKS)
}

/// DE: Rechte wie auf FAT mit `fmask`/`dmask`: der angefragte Modus zählt nicht.
/// EN: Permissions as on FAT with `fmask`/`dmask`: the requested mode does not count.
pub(crate) fn fat_masks(fmask: u32, dmask: u32) -> impl Drop {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            MOUNT_MASKS.with(|m| m.set(None));
        }
    }
    MOUNT_MASKS.with(|m| m.set(Some((fmask, dmask))));
    Clear
}

/// DE: Modus, wie ihn ein FAT-Mount mit den gesetzten Masken zeigen würde.
/// EN: Mode as a FAT mount with the set masks would show it.
pub(crate) fn masked(mode: u32, is_dir: bool) -> u32 {
    match MOUNT_MASKS.with(Cell::get) {
        Some((fmask, dmask)) => (mode & !0o7777) | (0o777 & !if is_dir { dmask } else { fmask }),
        None => mode,
    }
}
