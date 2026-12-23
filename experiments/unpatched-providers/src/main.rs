//! Phase 3 experiment: does `hardened::run` contain provider crates that were not modified?
//! One process = one run: measurement first, then control A (deliberately leaked copies) with the same scanner.
//! Usage: see README.md.

#[path = "../../../tests/common/residue.rs"]
mod residue;

mod aes_gcm;
mod age_file;
mod algorithms;
mod argon;
mod io;
mod ml_kem;
mod pgp_file;
mod random;

use algorithms::{Algorithm, Guard};
use pqkeep_platform::hardened::{self, Kind};
use pqkeep_platform::{secret_heap, secret_stack};
use residue::{StackProbe, scan};
use std::hint::black_box;
use std::io::Write;
use std::time::Instant;

#[global_allocator]
static ALLOC: secret_heap::SecretAlloc = secret_heap::SecretAlloc;

pub fn byte(base: u8, step: u8, i: usize) -> u8 {
    base ^ (i as u8).wrapping_mul(step)
}

pub fn fill(out: &mut [u8], (base, step): (u8, u8)) {
    let (base, step) = black_box((base, step));
    for (i, b) in out.iter_mut().enumerate() {
        // Volatile: no vectorised copy of the pattern in between.
        unsafe { core::ptr::write_volatile(b, byte(base, step, i)) };
    }
}

/// Expected values are passed in inverted, so that the measured process holds no extra copy.
pub fn inverted_eq(value: &[u8], inverted: &[u8]) -> bool {
    value.len() == inverted.len() && value.iter().zip(inverted).all(|(a, b)| *a == !*b)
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
    let mut slot = [0u8; 16384];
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

/// Runs in the locked stack and heap that PQKeep would use.
fn guarded(guard: Guard, f: impl FnOnce() -> bool) -> bool {
    match guard {
        Guard::Hardened(kind) => hardened::run(kind, f).unwrap(),
        Guard::Sized(stack, heap) => secret_stack::run(stack, || secret_heap::scope(heap, f))
            .unwrap()
            .unwrap(),
    }
}

fn residue(alg: &Algorithm, args: &[String]) {
    let [guard, case, needle_file, external] = args else {
        panic!("residue <algorithm> <direct|run|run-cold> <null|case> <needles> <external>")
    };
    let needles = needles(needle_file);
    let external = std::fs::read(external).unwrap();
    let mut probe = StackProbe::new();
    let call = match case.as_str() {
        "null" => alg.null,
        name => alg.cases.iter().find(|c| c.0 == name).expect("case").1,
    };
    if guard != "run-cold" {
        (alg.prepare)();
    }
    let ok = match guard.as_str() {
        "direct" => deep(6, || call(&external)),
        "run" | "run-cold" => deep(6, || guarded(alg.guard, || call(&external))),
        _ => panic!("guard"),
    };
    measure("result", &needles, &mut probe);
    deep(6, || plant_on_stack(&needles));
    let planted = plant_on_heap(&needles);
    measure("control", &needles, &mut probe);
    println!("done\tok={}", ok && planted);
}

/// Stack and heap demand of one call (one process per case: the test random source counts its draws).
fn demand(alg: &Algorithm, name: &str, external: &str) {
    let external = std::fs::read(external).unwrap();
    let call = match name {
        "null" => alg.null,
        name => alg.cases.iter().find(|c| c.0 == name).expect("case").1,
    };
    (alg.prepare)();
    let (heap, stack) = secret_stack::run_probed(2048, || {
        secret_heap::scope_probed(4096, || call(&external)).map_err(|e| e.to_string())
    })
    .unwrap();
    let (ok, heap) = heap.unwrap();
    println!(
        "demand\t{name}\tok={ok}\tstack={}\tstack_clean={}\theap={}\tallocations={}\theap_clean={}",
        stack.high_water, stack.clean, heap.high_water, heap.allocations, heap.clean
    );
}

/// The input files for the measurement, made on the measured way itself.
fn emit(alg: &Algorithm, what: &str, external: &str) {
    let external = std::fs::read(external).unwrap();
    (alg.prepare)();
    let out = (alg.emit)(what, &external);
    std::io::stdout().write_all(&out).unwrap();
}

fn time(alg: &Algorithm, name: &str, guard: &str, external: &str) {
    let external = std::fs::read(external).unwrap();
    (alg.prepare)();
    for mut bench in algorithms::benches(name, &external) {
        let start = Instant::now();
        for _ in 0..bench.rounds {
            let ok = match guard {
                "direct" => (bench.call)(&external),
                _ => guarded(bench.guard, || (bench.call)(&external)),
            };
            assert!(ok);
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(bench.rounds);
        println!(
            "time\t{guard}\t{}\t{us:.1}\t{}",
            bench.label,
            status("VmHWM:")
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let alg = algorithms::find(&args[1]);
    // The pool must exist before the first hardened call.
    #[cfg(feature = "parallel")]
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build_global()
        .unwrap();
    match args[0].as_str() {
        "residue" => residue(&alg, &args[2..]),
        "demand" => demand(&alg, &args[2], &args[3]),
        "emit" => emit(&alg, &args[2], &args[3]),
        "time" => time(&alg, &args[1], &args[2], &args[3]),
        _ => panic!("residue|demand|emit|time"),
    }
}
