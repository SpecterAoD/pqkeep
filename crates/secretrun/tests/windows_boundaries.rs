//! What another process of the same user gets to see on Windows while a call runs: its memory, and a dump as an error
//! report takes it. Nothing hides locked memory there, so these tests record gaps that the README names.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation, clippy::panic)]

mod common {
    pub mod allocator;
}

use secretrun::{Limits, Public, SecretBytes, run};
use std::fs::File;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::channel;
use windows_sys::Win32::System::Diagnostics::Debug::{
    MINIDUMP_TYPE, MiniDumpNormal, MiniDumpWithFullMemory, MiniDumpWriteDump, ReadProcessMemory,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQueryEx,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

const CHILD: &str = "SECRETRUN_WINDOWS_BOUNDARY_CHILD";
const LIMITS: Limits = Limits::kib(64, 64).allow_mlock(true);
const READY: &str = "all copies exist";

/// Where the child holds a copy, each with bytes of its own.
const PLACES: [&str; 5] = [
    "ordinary heap",
    "ordinary stack",
    "stack of run",
    "heap of run",
    "buffer",
];

fn byte(place: usize, i: usize) -> u8 {
    0x69 ^ (i as u8).wrapping_mul(29) ^ (place as u8 + 1).wrapping_mul(0x35)
}

fn fill(place: usize, copy: &mut [u8]) {
    for (i, slot) in copy.iter_mut().enumerate() {
        *slot = black_box(byte(place, i));
    }
}

/// Holds one copy in every place until the parent closes the input.
fn hold() {
    let mut heap = vec![0; 32];
    fill(0, &mut heap);
    let mut buffer = SecretBytes::zeroed_allow_mlock(32, true).unwrap();
    fill(4, buffer.expose_mut());
    let (filled, stack_filled) = channel();
    let holder = std::thread::spawn(move || {
        let mut stack = [0; 32];
        fill(1, &mut stack);
        black_box(&mut stack);
        filled.send(()).unwrap();
        std::thread::park();
        black_box(&mut stack);
    });
    stack_filled.recv().unwrap();
    run(LIMITS, Public(()), |Public(())| {
        let mut stack = [0; 32];
        fill(2, &mut stack);
        black_box(&mut stack);
        let mut heap = vec![0; 32];
        fill(3, &mut heap);
        println!("{READY}");
        let mut end = [0];
        let _ = std::io::stdin().read(&mut end);
        black_box((&mut stack, &mut heap));
    })
    .unwrap();
    black_box((&heap, buffer.expose()));
    holder.thread().unpark();
    holder.join().unwrap();
}

fn holding_child(test: &str) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", "--test-threads=1", test])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.as_mut().unwrap());
    let mut printed = String::new();
    while !printed.contains(READY) {
        assert!(output.read_line(&mut printed).unwrap() > 0, "{printed}");
    }
    child
}

fn release(mut child: Child) {
    child.stdin.take().unwrap().write_all(b"x").unwrap();
    child.wait().unwrap();
}

fn found_in(memory: &[u8]) -> [bool; PLACES.len()] {
    std::array::from_fn(|place| {
        memory
            .windows(32)
            .any(|w| w.iter().enumerate().all(|(i, b)| *b == byte(place, i)))
    })
}

/// A handle with the rights that any program of the same user gets.
fn open(child: &Child) -> OwnedHandle {
    let rights = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    // SAFETY: No pointers; the handle is checked and belongs to us.
    unsafe {
        let handle = OpenProcess(rights, 0, child.id());
        assert!(!handle.is_null(), "{}", std::io::Error::last_os_error());
        OwnedHandle::from_raw_handle(handle)
    }
}

/// Everything readable of another process, searched region by region.
fn found_in_process(process: &OwnedHandle) -> [bool; PLACES.len()] {
    let process = process.as_raw_handle();
    let (mut address, mut found) = (0, [false; PLACES.len()]);
    loop {
        let mut region = MEMORY_BASIC_INFORMATION::default();
        let size = size_of_val(&region);
        let at = std::ptr::without_provenance(address);
        // SAFETY: Valid handle; pointer to our own structure and its size.
        if unsafe { VirtualQueryEx(process, at, &raw mut region, size) } == 0 {
            return found;
        }
        address = region.BaseAddress.addr() + region.RegionSize;
        if region.State != MEM_COMMIT || region.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
            continue;
        }
        let (mut memory, mut len) = (vec![0; region.RegionSize], 0);
        // SAFETY: The system checks the source and writes at most `memory.len()` bytes to `memory`.
        let done = unsafe {
            let to = memory.as_mut_ptr().cast();
            ReadProcessMemory(process, region.BaseAddress, to, memory.len(), &raw mut len)
        };
        if done != 0 {
            for (all, here) in found.iter_mut().zip(found_in(&memory[..len])) {
                *all |= here;
            }
        }
    }
}

/// The places whose copy is in a dump of `kind`. The dump is removed again.
fn found_in_dump(child: &Child, process: &OwnedHandle, kind: MINIDUMP_TYPE) -> [bool; 5] {
    let name = format!("secretrun-{}-{kind}.dmp", child.id());
    let path = std::env::temp_dir().join(name);
    let file = File::create_new(&path).unwrap();
    let (process, none) = (process.as_raw_handle(), std::ptr::null());
    // SAFETY: Valid handles of the process and of a file open for writing; the three optional pointers are null.
    let done = unsafe {
        MiniDumpWriteDump(
            process,
            child.id(),
            file.as_raw_handle(),
            kind,
            none,
            none.cast(),
            none.cast(),
        )
    };
    let error = std::io::Error::last_os_error();
    drop(file);
    let dump = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_ne!(done, 0, "{error}");
    found_in(&dump)
}

#[test]
fn another_process_and_a_full_dump_see_everything_a_small_dump_only_stacks() {
    let test = "another_process_and_a_full_dump_see_everything_a_small_dump_only_stacks";
    if std::env::var_os(CHILD).is_some() {
        return hold();
    }
    let child = holding_child(test);
    let process = open(&child);
    let memory = found_in_process(&process);
    let full = found_in_dump(&child, &process, MiniDumpWithFullMemory);
    let small = found_in_dump(&child, &process, MiniDumpNormal);
    release(child);
    println!("{PLACES:?}\nmemory {memory:?}\nfull {full:?}\nsmall {small:?}");
    assert_eq!(memory, [true; 5]);
    assert_eq!(full, [true; 5]);
    assert_eq!(small, [false, true, true, false, false]);
}
