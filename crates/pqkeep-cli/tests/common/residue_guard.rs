//! DE: Linux-Guard-Seiten aus einer smaps-VMA nur anhand des Kernel-Markers ausschließen.
//! EN: Exclude Linux guard pages from an smaps VMA only with the kernel's marker.

use super::Region;
use std::io;

const GUARD_BIT: u64 = 1 << 58;
const BATCH_PAGES: usize = 4096;

pub(super) fn page_size() -> u64 {
    let auxv = std::fs::read("/proc/self/auxv").expect("read own auxiliary vector");
    let width = std::mem::size_of::<usize>();
    auxv.chunks_exact(width * 2)
        .find_map(|pair| {
            let key = usize::from_ne_bytes(pair[..width].try_into().unwrap());
            (key as u64 == libc::AT_PAGESZ)
                .then(|| usize::from_ne_bytes(pair[width..].try_into().unwrap()) as u64)
        })
        .filter(|size| *size > 0)
        .expect("valid AT_PAGESZ in own auxiliary vector")
}

fn append(out: &mut Vec<Region>, region: &Region, start: u64, end: u64) {
    if start < end {
        out.push(Region {
            name: region.name.clone(),
            start,
            end,
            locked_kb: region.locked_kb,
        });
    }
}

/// DE: Ein Guard-Marker bezeichnet keine lesbaren Bytes; jede fehlende Pagemap-Antwort ist ein Fehler.
/// EN: A guard marker has no readable bytes; any missing pagemap response is an error.
pub(super) fn without_guard_pages(
    regions: Vec<Region>,
    page: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Vec<Region>> {
    let mut result = Vec::new();
    let mut entries = vec![0u8; BATCH_PAGES * 8];
    for region in regions {
        let mut segment_start = region.start;
        let mut address = region.start;
        while address < region.end {
            let pages = ((region.end - address) / page).min(BATCH_PAGES as u64) as usize;
            if pages == 0 {
                return Err(io::Error::other("unaligned memory region"));
            }
            read((address / page) * 8, &mut entries[..pages * 8])?;
            for (index, bytes) in entries[..pages * 8].as_chunks::<8>().0.iter().enumerate() {
                if u64::from_ne_bytes(*bytes) & GUARD_BIT != 0 {
                    let guard = address + index as u64 * page;
                    append(&mut result, &region, segment_start, guard);
                    segment_start = guard + page;
                }
            }
            address += pages as u64 * page;
        }
        append(&mut result, &region, segment_start, region.end);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "residue_guard_tests.rs"]
mod tests;
