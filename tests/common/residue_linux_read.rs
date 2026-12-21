//! DE: Linux-Prozessleser und vollständige Bytezählung. EN: Linux process reader and full byte accounting.

use super::{Hits, guard, regions, scan_regions};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

const MAX_STALE_RETRIES: usize = 2;

/// DE: Durchsucht den Prozess vollständig; nur nachweislich verschwundene VMAs erlauben einen neuen Versuch.
/// EN: Scans the whole process; only a proven vanished VMA permits a fresh attempt.
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    retry_vanished(|| scan_once(needles)).expect("incomplete scan of own process memory")
}

pub(super) fn retry_vanished<T>(
    mut attempt: impl FnMut() -> (io::Result<T>, bool),
) -> io::Result<T> {
    for index in 0..=MAX_STALE_RETRIES {
        let (result, vanished) = attempt();
        match result {
            Ok(value) => return Ok(value),
            Err(_) if vanished && index < MAX_STALE_RETRIES => {}
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

fn scan_once(needles: &[&[u8]]) -> (io::Result<Vec<Hits>>, bool) {
    let mem = File::open("/proc/self/mem").unwrap();
    let (regions, snapshot) = regions();
    let page = guard::page_size();
    let pagemap = File::open("/proc/self/pagemap").expect("open own pagemap");
    let regions =
        guard::without_guard_pages(regions, page, |at, buf| pagemap.read_exact_at(buf, at))
            .expect("classify own guard pages");
    // DE: `memfd_secret`-Bereiche: Lesen muss mit EIO scheitern (Beleg des Schutzes), dann nicht durchsuchen.
    // EN: `memfd_secret` regions: reading must fail with EIO (proof of the protection), then skip them.
    let (sealed, regions): (Vec<_>, Vec<_>) = regions
        .into_iter()
        .partition(|r| r.name == super::SECRETMEM);
    // DE/EN: Rohes `read_at`, damit die Fehlernummer erhalten bleibt / raw `read_at` keeps the errno.
    if let Err(error) = verify_sealed(&sealed, |at, buf| mem.read_at(buf, at).map(drop)) {
        return (Err(error), false);
    }
    let mut vanished = false;
    let result = scan_regions(&regions, needles, |at, buf| {
        let result = read_mem_exact(&mem, at, buf);
        if result.is_err() {
            vanished = address_unmapped(at).unwrap_or(false);
        }
        result
    });
    let result = result.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "{error}; smaps buffer [{:#x}..{:#x})",
                snapshot.as_ptr() as usize,
                snapshot.as_ptr() as usize + snapshot.capacity()
            ),
        )
    });
    std::hint::black_box(&snapshot);
    let result = result.map(|mut all| {
        for hits in &mut all {
            hits.sealed = sealed.len();
        }
        all
    });
    (result, vanished)
}

/// DE: Jeder `memfd_secret`-Bereich muss beim Lesen mit EIO scheitern; gelingt das Lesen oder kommt ein anderer
/// Fehler, ist die Messung ungültig. EN: Every `memfd_secret` region must fail to read with EIO; a successful read
/// or another error invalidates the measurement.
pub(super) fn verify_sealed(
    sealed: &[super::Region],
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    for region in sealed {
        let mut byte = [0u8; 1];
        match read(region.start, &mut byte) {
            Err(error) if error.raw_os_error() == Some(libc::EIO) => {}
            other => {
                let message = format!("secretmem [{:#x}..) not sealed: {other:?}", region.start);
                return Err(io::Error::other(message));
            }
        }
    }
    Ok(())
}

pub(super) fn address_unmapped(at: u64) -> io::Result<bool> {
    for line in std::fs::read_to_string("/proc/self/maps")?.lines() {
        let Some((start, end)) = line
            .split_whitespace()
            .next()
            .and_then(|s| s.split_once('-'))
        else {
            return Err(io::Error::other("invalid maps entry"));
        };
        let parse = |value| u64::from_str_radix(value, 16).map_err(io::Error::other);
        if parse(start)? <= at && at < parse(end)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn read_mem_exact(mem: &File, at: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let address = at + filled as u64;
        match mem.read_at(&mut buf[filled..], address) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short process-memory read at {address:#x}"),
                ));
            }
            Ok(n) => filled += n,
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("process-memory read at {address:#x}: {error}"),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn stable_snapshot(mut read: impl FnMut(&mut String)) -> String {
    let mut text = String::with_capacity(1 << 20);
    for _ in 0..4 {
        text.clear();
        let capacity = text.capacity();
        read(&mut text);
        // DE/EN: Eine Reallokation während des Lesens kann eine bereits gelistete VMA entfernen.
        if text.capacity() == capacity {
            return text;
        }
    }
    panic!("smaps snapshot buffer did not stabilize");
}

pub(super) fn stable_smaps() -> String {
    use std::io::Read;

    stable_snapshot(|text| {
        std::fs::File::open("/proc/self/smaps")
            .unwrap()
            .read_to_string(text)
            .unwrap();
    })
}
