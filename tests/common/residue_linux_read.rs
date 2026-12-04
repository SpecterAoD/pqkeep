//! DE: Linux-Prozessleser und vollständige Bytezählung. EN: Linux process reader and full byte accounting.

use super::{Hits, guard, regions, scan_regions};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// DE: Durchsucht den Prozess in einem Durchgang nach invertierten Mustern; jeder Lesefehler scheitert.
/// EN: Scans the process once for inverted patterns; every read error fails.
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    let mem = File::open("/proc/self/mem").unwrap();
    let (regions, snapshot) = regions();
    let page = guard::page_size();
    let pagemap = File::open("/proc/self/pagemap").expect("open own pagemap");
    let regions =
        guard::without_guard_pages(regions, page, |at, buf| pagemap.read_exact_at(buf, at))
            .expect("classify own guard pages");
    let result = scan_regions(&regions, needles, |at, buf| read_mem_exact(&mem, at, buf));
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
    result.expect("incomplete scan of own process memory")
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
