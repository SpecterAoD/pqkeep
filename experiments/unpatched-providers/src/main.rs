//! Phase 3 experiment: does `hardened::run` contain provider crates that were not modified?
//! One process = one run: measurement first, then control A (deliberately leaked copies) with the same scanner.
//! Usage: see README.md.

#[path = "../../../tests/common/residue.rs"]
mod residue;

mod aes_gcm;

use pqkeep_platform::hardened::{self, Kind};
use pqkeep_platform::{secret_heap, secret_stack};
use residue::{StackProbe, scan};
use std::hint::black_box;
use std::time::Instant;

#[global_allocator]
static ALLOC: secret_heap::SecretAlloc = secret_heap::SecretAlloc;

pub fn byte(base: u8, step: u8, i: usize) -> u8 {
    base ^ (i as u8).wrapping_mul(step)
}

/// Run `f` some frames deeper so that the scanner does not overwrite its dead frames.
fn deep<R>(levels: usize, f: impl FnOnce() -> R) -> R {
    if levels == 0 {
        return f();
    }
    let mut pad = [0u8; 2048];
    black_box(&mut pad);
    let result = deep(levels - 1, f);
    black_box(&pad);
    result
}

struct Needle {
    name: String,
    inverted: Vec<u8>,
}

/// Needles come from another process and only inverted.
fn needles(path: &str) -> Vec<Needle> {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(|line| {
            let (name, hex) = line.split_once('\t').unwrap();
            Needle {
                name: name.into(),
                inverted: unhex(hex),
            }
        })
        .collect()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn measure(phase: &str, needles: &[Needle], probe: &mut StackProbe) {
    // The stack first: it is the part the scanner itself could overwrite.
    let stack: Vec<usize> = needles.iter().map(|n| probe.count(&n.inverted)).collect();
    let refs: Vec<&[u8]> = needles.iter().map(|n| n.inverted.as_slice()).collect();
    let hits = scan(&refs);
    for ((needle, stack), hits) in needles.iter().zip(stack).zip(hits) {
        println!(
            "{phase}\t{}\t{stack}\t{}\t{}\t{}",
            needle.name,
            hits.open,
            hits.locked + hits.stack,
            hits.places.join(",")
        );
    }
}

/// Control A, stack half: a dead frame that held every pattern.
#[inline(never)]
fn plant_on_stack(needles: &[Needle]) {
    let mut slot = [0u8; 4096];
    let mut at = 0;
    for needle in needles {
        for b in &needle.inverted {
            slot[at] = !b;
            at += 1;
        }
    }
    black_box(&mut slot);
}

/// Control A, heap half: a copy that a hardened call lets escape into the normal heap.
fn plant_on_heap(needles: &[Needle]) -> bool {
    hardened::run(Kind::Aead, || {
        secret_heap::outside(|| {
            for needle in needles {
                let copy: Vec<u8> = needle.inverted.iter().map(|b| !b).collect();
                std::mem::forget(black_box(copy));
            }
        });
        true
    })
    .unwrap()
}

fn status(field: &str) -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(field).map(|v| v.trim().into()))
        .unwrap()
}

fn residue(args: &[String]) {
    let [guard, case, needle_file, sealed_file] = args else {
        panic!("residue <direct|run> <null|success|wrong-tag> <needles> <sealed>")
    };
    let needles = needles(needle_file);
    let sealed = std::fs::read(sealed_file).unwrap();
    let mut probe = StackProbe::new();
    let call = || match case.as_str() {
        "null" => aes_gcm::null(4096),
        "success" => aes_gcm::success(4096),
        "wrong-tag" => aes_gcm::wrong_tag(&sealed),
        _ => panic!("case"),
    };
    let ok = match guard.as_str() {
        "direct" => deep(6, call),
        "run" => deep(6, || hardened::run(Kind::Aead, call).unwrap()),
        _ => panic!("guard"),
    };
    measure("result", &needles, &mut probe);
    deep(6, || plant_on_stack(&needles));
    let planted = plant_on_heap(&needles);
    measure("control", &needles, &mut probe);
    println!("done\tok={}", ok && planted);
}

/// Stack and heap demand of one call.
fn demand(sealed_file: &str) {
    let sealed = std::fs::read(sealed_file).unwrap();
    let report = |name: &str, call: &dyn Fn() -> bool| {
        let (heap, stack) = secret_stack::run_probed(512, || {
            secret_heap::scope_probed(1024, call).map_err(|e| e.to_string())
        })
        .unwrap();
        let (ok, heap) = heap.unwrap();
        println!(
            "demand\t{name}\tok={ok}\tstack={}\tstack_clean={}\theap={}\tallocations={}\theap_clean={}",
            stack.high_water, stack.clean, heap.high_water, heap.allocations, heap.clean
        );
    };
    report("null", &|| aes_gcm::null(4096));
    report("success", &|| aes_gcm::success(4096));
    report("wrong-tag", &|| aes_gcm::wrong_tag(&sealed));
}

fn time(guard: &str) {
    for (len, rounds) in [(4096usize, 2000u32), (1 << 20, 100)] {
        let mut buf = vec![0u8; len];
        let start = Instant::now();
        for _ in 0..rounds {
            let ok = match guard {
                "direct" => aes_gcm::seal_in(&mut buf),
                _ => hardened::run(Kind::Aead, || aes_gcm::seal_in(&mut buf)).unwrap(),
            };
            assert!(ok);
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds);
        println!("time\t{guard}\t{len}\t{us:.1}\t{}", status("VmHWM:"));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("residue") => residue(&args[1..]),
        Some("demand") => demand(&args[1]),
        Some("time") => time(&args[1]),
        _ => panic!("residue|demand|time"),
    }
}
