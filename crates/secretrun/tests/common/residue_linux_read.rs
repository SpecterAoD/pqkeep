//! Linux process reader and full byte accounting.

use super::{Hits, Region, guard, scan_regions};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Is `address` in a `memfd_secret` region?
pub fn sealed_contains(address: usize) -> bool {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read own maps");
    let address = address as u64;
    maps.lines()
        .filter(|l| l.split_whitespace().nth(5) == Some(SECRETMEM))
        .any(|l| {
            let range = l.split_whitespace().next().unwrap();
            let (s, e) = range.split_once('-').unwrap();
            (u64::from_str_radix(s, 16).unwrap()..u64::from_str_radix(e, 16).unwrap())
                .contains(&address)
        })
}

/// Name of `memfd_secret` mappings.
pub(super) const SECRETMEM: &str = "/secretmem";

/// Writable memory regions with their locked size from /proc/self/smaps.
fn regions() -> (Vec<Region>, String) {
    let text = stable_smaps();
    let mut regions: Vec<Region> = Vec::new();
    let mut readable = false;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let perms = parts.next().unwrap_or("");
        if first.contains('-')
            && perms.len() == 4
            && first.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            let name = line
                .split_whitespace()
                .nth(5)
                .unwrap_or("[anon]")
                .to_string();
            let (s, e) = first.split_once('-').unwrap();
            readable =
                perms.starts_with("rw") && !name.starts_with("[vvar") && !name.starts_with("[vsys");
            if readable {
                regions.push(Region {
                    name,
                    start: u64::from_str_radix(s, 16).unwrap(),
                    end: u64::from_str_radix(e, 16).unwrap(),
                    locked_kb: 0,
                });
            }
        } else if readable && line.starts_with("Locked:") {
            regions.last_mut().unwrap().locked_kb =
                line.split_whitespace().nth(1).unwrap().parse().unwrap();
        }
    }
    // The smaps string is itself part of the snapshot and must live until after the scan.
    (regions, text)
}

const MAX_STALE_RETRIES: usize = 2;

/// Scans the whole process; only a proven vanished VMA permits a fresh attempt.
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

/// Writable regions without guard pages: newer glibc marks a guard page inside the stack mapping instead of splitting it.
pub(super) fn readable_regions() -> (Vec<Region>, String) {
    let (regions, snapshot) = regions();
    let pagemap = File::open("/proc/self/pagemap").expect("open own pagemap");
    let read = |at, buf: &mut [u8]| pagemap.read_exact_at(buf, at);
    let regions = guard::without_guard_pages(regions, guard::page_size(), read)
        .expect("classify own guard pages");
    (regions, snapshot)
}

fn scan_once(needles: &[&[u8]]) -> (io::Result<Vec<Hits>>, bool) {
    let mem = File::open("/proc/self/mem").unwrap();
    let (regions, snapshot) = readable_regions();
    // `memfd_secret` regions: reading must fail with EIO (proof of the protection), then skip them.
    let (sealed, regions): (Vec<_>, Vec<_>) =
        regions.into_iter().partition(|r| r.name == SECRETMEM);
    // Raw `read_at` keeps the errno.
    if let Err(error) = verify_sealed(&sealed, |at, buf| mem.read_at(buf, at).map(drop)) {
        return (Err(error), false);
    }
    let mut vanished = false;
    let result = scan_regions(&regions, needles, |at, buf| {
        let result = read_mem_exact(&mem, at, buf);
        if result.is_err() {
            vanished = partly_unmapped(at, at + buf.len() as u64).unwrap_or(false);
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

/// Every `memfd_secret` region must fail to read with EIO; a successful read
/// or another error invalidates the measurement.
pub(super) fn verify_sealed(
    sealed: &[Region],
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

/// Is any part of `start..end` no longer mapped? The kernel merges neighbouring mappings into one region, and only one of
/// them may vanish: the start of a failed read says nothing about the rest.
pub(super) fn partly_unmapped(start: u64, end: u64) -> io::Result<bool> {
    let mut covered = start;
    for line in std::fs::read_to_string("/proc/self/maps")?.lines() {
        let Some((from, to)) = line
            .split_whitespace()
            .next()
            .and_then(|s| s.split_once('-'))
        else {
            return Err(io::Error::other("invalid maps entry"));
        };
        let parse = |value| u64::from_str_radix(value, 16).map_err(io::Error::other);
        if parse(from)? <= covered && covered < parse(to)? {
            covered = parse(to)?;
        }
    }
    Ok(covered < end)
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

/// The kernel releases the memory map between two reads of smaps. If another thread merges mappings in between, the
/// listing names the same bytes twice.
fn names_bytes_twice(smaps: &str) -> bool {
    let mut last_end = 0;
    smaps
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.split_once('-'))
        .filter_map(|(start, end)| {
            let parse = |value| u64::from_str_radix(value, 16).ok();
            Some((parse(start)?, parse(end)?))
        })
        .any(|(start, end)| start < std::mem::replace(&mut last_end, end))
}

pub(super) fn stable_snapshot(mut read: impl FnMut(&mut String)) -> String {
    let mut text = String::with_capacity(1 << 20);
    for _ in 0..4 {
        text.clear();
        let capacity = text.capacity();
        read(&mut text);
        // A reallocation during reading can remove a VMA that is already listed.
        if text.capacity() == capacity && !names_bytes_twice(&text) {
            return text;
        }
    }
    panic!("smaps snapshot did not stabilize");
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
